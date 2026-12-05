/*
 * Copyright (C) 2021 - 2025 Elytrium
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package net.elytrium.limboauth.handler;

import com.j256.ormlite.dao.Dao;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.scheduler.ScheduledTask;
import java.sql.SQLException;
import java.text.MessageFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.dialog.ConfigurationDialogTransport;
import net.elytrium.limboauth.dialog.DialogFactory;
import net.elytrium.limboauth.dialog.DialogSessionState;
import net.elytrium.limboauth.dialog.DialogSessionState.DialogKind;
import net.elytrium.limboauth.dialog.DialogSessionState.PendingDialog;
import net.elytrium.limboauth.dialog.DialogSessionState.Response;
import net.elytrium.limboauth.dialog.DialogSessionState.ResponseType;
import net.elytrium.limboauth.dialog.packet.DialogResponsePacket;
import net.elytrium.limboauth.event.PostAuthorizationEvent;
import net.elytrium.limboauth.event.PostRegisterEvent;
import net.elytrium.limboauth.event.TaskEvent;
import net.elytrium.limboauth.model.RegisteredPlayer;
import net.elytrium.limboauth.model.SQLRuntimeException;
import net.kyori.adventure.text.Component;
import org.checkerframework.checker.nullness.qual.Nullable;

/**
 * Runs LimboAuth's normal credential checks while the client remains in the
 * configuration phase, before LimboAPI or a backend sends world data.
 */
public final class PreJoinAuthSession {

  private final Dao<RegisteredPlayer, String> playerDao;
  private final Player player;
  private final LimboAuth plugin;
  private final long startedAt = System.currentTimeMillis();
  private final DialogSessionState dialogState = new DialogSessionState();
  private final AuthenticationAttemptTracker attempts =
      new AuthenticationAttemptTracker(Settings.IMP.MAIN.LOGIN_ATTEMPTS);
  private final AtomicBoolean active = new AtomicBoolean(true);
  private final AtomicBoolean submissionInFlight = new AtomicBoolean();
  private final AtomicBoolean eventStarted = new AtomicBoolean();
  private final AtomicBoolean completionStarted = new AtomicBoolean();

  @Nullable
  private volatile RegisteredPlayer playerInfo;
  @Nullable
  private volatile ConfigurationDialogTransport transport;
  @Nullable
  private volatile ScheduledTask timeoutTask;
  @Nullable
  private volatile String temporaryPassword;
  private volatile boolean totpState;

  public PreJoinAuthSession(Dao<RegisteredPlayer, String> playerDao, Player player,
      LimboAuth plugin, @Nullable RegisteredPlayer playerInfo) {
    this.playerDao = playerDao;
    this.player = player;
    this.plugin = plugin;
    this.playerInfo = playerInfo;
  }

  public void start() {
    if (!this.plugin.claimPreJoinSession(this.player.getUsername(), this)) {
      this.player.disconnect(this.message(Settings.IMP.MAIN.STRINGS.DIALOG_ALREADY_AUTHENTICATING));
      this.active.set(false);
      this.dialogState.close();
      return;
    }

    this.plugin.executeAsync(this::prepare);
  }

  private void prepare() {
    if (!this.isActive()) {
      this.disconnectCleanup();
      return;
    }

    try {
      if (this.playerInfo == null && !this.checkRegistrationLimit()) {
        this.disconnect(this.message(Settings.IMP.MAIN.STRINGS.IP_LIMIT_KICK));
        return;
      }
      if (this.playerInfo != null
          && !this.player.getUsername().equals(this.playerInfo.getNickname())) {
        this.disconnect(this.message(MessageFormat.format(
            Settings.IMP.MAIN.STRINGS.WRONG_NICKNAME_CASE_KICK,
            this.playerInfo.getNickname(), this.player.getUsername())));
        return;
      }
    } catch (SQLException exception) {
      this.databaseFailure(exception);
      return;
    }

    ConfigurationDialogTransport newTransport = new ConfigurationDialogTransport(
        this.player, this::handleResponse, this::disconnectCleanup, this::transportFailure);
    this.transport = newTransport;
    newTransport.install().whenComplete((installed, throwable) -> {
      if (throwable != null || !Boolean.TRUE.equals(installed)) {
        this.transportFailure();
        return;
      }
      if (!this.isActive()) {
        this.disconnectCleanup();
        return;
      }
      this.scheduleTimeout();
      this.showDialog(null);
    });
  }

  private boolean checkRegistrationLimit() throws SQLException {
    String ip = this.player.getRemoteAddress().getAddress().getHostAddress();
    List<RegisteredPlayer> alreadyRegistered = this.playerDao.queryForEq(RegisteredPlayer.IP_FIELD, ip);
    if (alreadyRegistered == null) {
      return true;
    }

    int validRegistrations = alreadyRegistered.size();
    if (Settings.IMP.MAIN.IP_LIMIT_VALID_TIME > 0) {
      for (RegisteredPlayer registeredPlayer : alreadyRegistered.stream()
          .filter(registeredPlayer -> registeredPlayer.getRegDate()
              < System.currentTimeMillis() - Settings.IMP.MAIN.IP_LIMIT_VALID_TIME)
          .collect(Collectors.toList())) {
        registeredPlayer.setIP("");
        this.playerDao.update(registeredPlayer);
        --validRegistrations;
      }
    }
    return validRegistrations < Settings.IMP.MAIN.IP_LIMIT_REGISTRATIONS;
  }

  private void scheduleTimeout() {
    long remaining = Settings.IMP.MAIN.AUTH_TIME - (System.currentTimeMillis() - this.startedAt);
    if (remaining <= 0) {
      this.timeout();
      return;
    }
    this.timeoutTask = this.plugin.getServer().getScheduler().buildTask(this.plugin, this::timeout)
        .delay(remaining, TimeUnit.MILLISECONDS).schedule();
  }

  private void timeout() {
    if (this.active.compareAndSet(true, false)) {
      this.closeTransport();
      this.player.disconnect(this.message(Settings.IMP.MAIN.STRINGS.TIMES_UP));
      this.cleanupClaim();
    }
  }

  private void handleResponse(DialogResponsePacket packet) {
    if (!this.isActive()) {
      return;
    }

    Response response = this.dialogState.accept(packet.getAction());
    if (response.type() == ResponseType.IGNORED) {
      return;
    }
    if (response.type() == ResponseType.CANCEL) {
      this.handleCancellation();
      return;
    }

    DialogKind kind = response.kind();
    if (kind == null) {
      return;
    }
    switch (kind) {
      case REGISTER -> this.submitRegistration(
          valueOrEmpty(packet.getText("password")), packet.getText("confirmation"));
      case LOGIN -> this.submitLogin(valueOrEmpty(packet.getText("password")));
      case TOTP -> this.submitTotp(valueOrEmpty(packet.getText("code")));
      default -> {
      }
    }
  }

  private void handleCancellation() {
    switch (Settings.IMP.MAIN.DIALOG.CANCEL_ACTION) {
      case REOPEN -> this.showDialog(Settings.IMP.MAIN.STRINGS.DIALOG_CANCELLED);
      case COMMANDS -> this.fallbackToVirtualLimbo(true);
      case DISCONNECT -> this.disconnect(this.message(Settings.IMP.MAIN.STRINGS.DIALOG_CANCELLED));
      default -> throw new IllegalStateException("Unknown dialog cancel action");
    }
  }

  private void submitRegistration(String password, @Nullable String confirmation) {
    this.startSubmission(() -> {
      AuthInputValidator.RegistrationError error = AuthInputValidator.validateRegistration(
          password,
          confirmation,
          Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD,
          Settings.IMP.MAIN.MIN_PASSWORD_LENGTH,
          Settings.IMP.MAIN.MAX_PASSWORD_LENGTH,
          Settings.IMP.MAIN.CHECK_PASSWORD_STRENGTH,
          this.plugin.getUnsafePasswords()
      );
      if (error != AuthInputValidator.RegistrationError.NONE) {
        this.showDialog(this.registrationError(error));
        return;
      }

      RegisteredPlayer registeredPlayer = new RegisteredPlayer(this.player).setPassword(password);
      if (!this.isActive()) {
        return;
      }
      try {
        this.playerDao.create(registeredPlayer);
        this.playerInfo = registeredPlayer;
        this.temporaryPassword = password;
      } catch (SQLException exception) {
        this.databaseFailure(exception);
        return;
      }
      if (!this.isActive()) {
        return;
      }

      this.eventStarted.set(true);
      PostRegisterEvent event = new PostRegisterEvent(
          completed -> this.plugin.executeAsync(() -> this.finishPostEvent(completed)),
          this.player, registeredPlayer, this.temporaryPassword);
      this.plugin.getServer().getEventManager().fire(event)
          .thenAccept(completed -> this.plugin.executeAsync(() -> this.finishPostEvent(completed)));
    });
  }

  private void submitLogin(String password) {
    this.startSubmission(() -> {
      RegisteredPlayer currentPlayer = this.playerInfo;
      boolean correct = currentPlayer != null && !password.isEmpty()
          && AuthSessionHandler.checkPassword(password, currentPlayer, this.playerDao);
      if (!this.isActive()) {
        return;
      }

      if (correct) {
        this.temporaryPassword = password;
        if (currentPlayer.getTotpToken().isEmpty()) {
          this.finishLogin();
        } else {
          this.totpState = true;
          this.showDialog(null);
        }
        return;
      }

      int remaining = this.attempts.recordFailure();
      if (remaining <= 0) {
        this.incrementBruteforceAttempts();
        this.disconnect(this.message(Settings.IMP.MAIN.STRINGS.LOGIN_WRONG_PASSWORD_KICK));
        return;
      }
      if (this.incrementBruteforceAttempts()) {
        this.showDialog(MessageFormat.format(
            Settings.IMP.MAIN.STRINGS.DIALOG_WRONG_PASSWORD, remaining));
      }
    });
  }

  private void submitTotp(String code) {
    this.startSubmission(() -> {
      RegisteredPlayer currentPlayer = this.playerInfo;
      if (currentPlayer != null
          && AuthSessionHandler.TOTP_CODE_VERIFIER.isValidCode(currentPlayer.getTotpToken(), code)) {
        this.finishLogin();
      } else if (this.incrementBruteforceAttempts()) {
        this.showDialog(Settings.IMP.MAIN.STRINGS.DIALOG_TOTP_WRONG);
      }
    });
  }

  private void startSubmission(Runnable submission) {
    if (!this.isActive() || this.eventStarted.get()
        || !this.submissionInFlight.compareAndSet(false, true)) {
      return;
    }

    this.dialogState.invalidate();
    this.plugin.executeAsync(() -> {
      try {
        if (this.isActive()) {
          submission.run();
        }
      } catch (Throwable throwable) {
        this.databaseFailure(throwable);
      } finally {
        this.submissionInFlight.set(false);
      }
    });
  }

  private void finishLogin() {
    RegisteredPlayer currentPlayer = this.playerInfo;
    if (!this.isActive() || currentPlayer == null
        || !this.eventStarted.compareAndSet(false, true)) {
      return;
    }

    this.plugin.clearBruteforceAttempts(this.player.getRemoteAddress().getAddress());
    PostAuthorizationEvent event = new PostAuthorizationEvent(
        completed -> this.plugin.executeAsync(() -> this.finishPostEvent(completed)),
        this.player, currentPlayer, this.temporaryPassword);
    this.plugin.getServer().getEventManager().fire(event)
        .thenAccept(completed -> this.plugin.executeAsync(() -> this.finishPostEvent(completed)));
  }

  private void finishPostEvent(TaskEvent event) {
    if (!this.isActive()) {
      return;
    }
    if (event.getResult() == TaskEvent.Result.CANCEL) {
      this.disconnect(event.getReason());
    } else if (event.getResult() != TaskEvent.Result.WAIT) {
      this.completeAuthentication();
    }
  }

  private void completeAuthentication() {
    if (!this.isActive() || !this.completionStarted.compareAndSet(false, true)) {
      return;
    }

    try {
      this.plugin.updateLoginData(this.player);
    } catch (SQLException exception) {
      this.databaseFailure(exception);
      return;
    }
    if (!this.active.compareAndSet(true, false) || !this.player.isActive()) {
      this.disconnectCleanup();
      return;
    }

    this.plugin.cacheAuthUser(this.player);
    this.temporaryPassword = null;
    this.closeTransport();
    this.cleanupClaim();
    this.plugin.continueLoginAfterPreJoin(this.player);
  }

  private void showDialog(@Nullable String error) {
    if (!this.isActive()) {
      return;
    }
    ConfigurationDialogTransport currentTransport = this.transport;
    if (currentTransport == null) {
      this.transportFailure();
      return;
    }

    DialogKind kind = this.totpState ? DialogKind.TOTP
        : this.playerInfo == null ? DialogKind.REGISTER : DialogKind.LOGIN;
    PendingDialog pending = this.dialogState.open(
        kind, Settings.IMP.MAIN.DIALOG.SHOW_CANCEL_BUTTON);
    currentTransport.show(DialogFactory.create(
        kind,
        pending,
        Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD,
        Settings.IMP.MAIN.MAX_PASSWORD_LENGTH,
        Settings.IMP.MAIN.DIALOG.ALLOW_CLOSE_WITH_ESCAPE,
        error
    ));
  }

  private String registrationError(AuthInputValidator.RegistrationError error) {
    return switch (error) {
      case PASSWORD_MISMATCH -> Settings.IMP.MAIN.STRINGS.DIALOG_PASSWORD_MISMATCH;
      case PASSWORD_TOO_SHORT -> Settings.IMP.MAIN.STRINGS.DIALOG_PASSWORD_TOO_SHORT;
      case PASSWORD_TOO_LONG -> Settings.IMP.MAIN.STRINGS.DIALOG_PASSWORD_TOO_LONG;
      case PASSWORD_UNSAFE -> Settings.IMP.MAIN.STRINGS.DIALOG_PASSWORD_UNSAFE;
      default -> throw new IllegalStateException("Unexpected registration validation result: " + error);
    };
  }

  private boolean incrementBruteforceAttempts() {
    this.plugin.incrementBruteforceAttempts(this.player.getRemoteAddress().getAddress());
    if (this.plugin.getBruteforceAttempts(this.player.getRemoteAddress().getAddress())
        >= Settings.IMP.MAIN.BRUTEFORCE_MAX_ATTEMPTS) {
      this.disconnect(this.message(Settings.IMP.MAIN.STRINGS.LOGIN_WRONG_PASSWORD_KICK));
      return false;
    }
    return true;
  }

  private void transportFailure() {
    if (Settings.IMP.MAIN.DIALOG.FALLBACK_TO_COMMANDS) {
      this.fallbackToVirtualLimbo(true);
    } else {
      this.disconnect(this.message(Settings.IMP.MAIN.STRINGS.DATABASE_ERROR_KICK));
    }
  }

  private void fallbackToVirtualLimbo(boolean commandsOnly) {
    if (!this.active.compareAndSet(true, false)) {
      return;
    }
    this.temporaryPassword = null;
    this.closeTransport();
    this.cleanupClaim();
    this.plugin.spawnAuthenticationLimbo(this.player, this.playerInfo, !commandsOnly);
  }

  private void disconnect(Component reason) {
    if (this.active.compareAndSet(true, false)) {
      this.temporaryPassword = null;
      this.closeTransport();
      this.player.disconnect(reason);
      this.cleanupClaim();
    }
  }

  private void disconnectCleanup() {
    if (this.active.compareAndSet(true, false)) {
      this.temporaryPassword = null;
      this.dialogState.close();
      this.cancelTimeout();
      this.cleanupClaim();
    }
  }

  private void closeTransport() {
    this.dialogState.close();
    this.cancelTimeout();
    ConfigurationDialogTransport currentTransport = this.transport;
    if (currentTransport != null) {
      currentTransport.close();
    }
  }

  private void cancelTimeout() {
    ScheduledTask currentTimeout = this.timeoutTask;
    if (currentTimeout != null) {
      currentTimeout.cancel();
    }
  }

  private void cleanupClaim() {
    this.plugin.releasePreJoinSession(this.player.getUsername(), this);
  }

  private boolean isActive() {
    return this.active.get() && this.player.isActive();
  }

  private Component message(String input) {
    return LimboAuth.getSerializer().deserialize(input);
  }

  private void databaseFailure(Throwable throwable) {
    this.disconnect(this.message(Settings.IMP.MAIN.STRINGS.DATABASE_ERROR_KICK));
    if (throwable instanceof RuntimeException runtimeException) {
      throw runtimeException;
    }
    throw new SQLRuntimeException(throwable instanceof SQLException sqlException
        ? sqlException : new SQLException("Pre-join authentication task failed", throwable));
  }

  private static String valueOrEmpty(@Nullable String value) {
    return value == null ? "" : value;
  }
}
