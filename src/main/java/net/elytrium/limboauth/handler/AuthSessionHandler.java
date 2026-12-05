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

import at.favre.lib.crypto.bcrypt.BCrypt;
import com.google.common.primitives.Longs;
import com.j256.ormlite.dao.Dao;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.proxy.protocol.packet.PluginMessagePacket;
import dev.samstevens.totp.code.CodeVerifier;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.DefaultCodeVerifier;
import dev.samstevens.totp.time.SystemTimeProvider;
import io.netty.buffer.ByteBuf;
import io.whitfin.siphash.SipHasher;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.text.MessageFormat;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import net.elytrium.commons.kyori.serialization.Serializer;
import net.elytrium.limboapi.api.Limbo;
import net.elytrium.limboapi.api.LimboSessionHandler;
import net.elytrium.limboapi.api.player.LimboPlayer;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.Settings.MAIN.DialogDisplayMode;
import net.elytrium.limboauth.dialog.DialogFactory;
import net.elytrium.limboauth.dialog.DialogProtocol;
import net.elytrium.limboauth.dialog.DialogSessionState;
import net.elytrium.limboauth.dialog.DialogSessionState.DialogKind;
import net.elytrium.limboauth.dialog.DialogSessionState.PendingDialog;
import net.elytrium.limboauth.dialog.DialogSessionState.Response;
import net.elytrium.limboauth.dialog.DialogSessionState.ResponseType;
import net.elytrium.limboauth.dialog.packet.DialogClearPacket;
import net.elytrium.limboauth.dialog.packet.DialogResponsePacket;
import net.elytrium.limboauth.dialog.packet.DialogShowPacket;
import net.elytrium.limboauth.event.PostAuthorizationEvent;
import net.elytrium.limboauth.event.PostRegisterEvent;
import net.elytrium.limboauth.event.TaskEvent;
import net.elytrium.limboauth.migration.MigrationHash;
import net.elytrium.limboauth.model.RegisteredPlayer;
import net.elytrium.limboauth.model.SQLRuntimeException;
import net.kyori.adventure.bossbar.BossBar;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.title.Title;
import org.checkerframework.checker.nullness.qual.Nullable;

public class AuthSessionHandler implements LimboSessionHandler {

  public static final CodeVerifier TOTP_CODE_VERIFIER = new DefaultCodeVerifier(new DefaultCodeGenerator(), new SystemTimeProvider());
  private static final BCrypt.Verifyer HASH_VERIFIER = BCrypt.verifyer();
  private static final BCrypt.Hasher HASHER = BCrypt.withDefaults();

  private static Component ratelimited;
  private static BossBar.Color bossbarColor;
  private static BossBar.Overlay bossbarOverlay;
  private static Component ipLimitKick;
  private static Component databaseErrorKick;
  private static String wrongNicknameCaseKick;
  private static Component timesUp;
  private static Component registerSuccessful;
  @Nullable
  private static Title registerSuccessfulTitle;
  private static Component[] loginWrongPassword;
  private static Component loginWrongPasswordKick;
  private static Component totp;
  @Nullable
  private static Title totpTitle;
  private static Component register;
  @Nullable
  private static Title registerTitle;
  private static Component[] login;
  @Nullable
  private static Title loginTitle;
  private static Component registerDifferentPasswords;
  private static Component registerPasswordTooLong;
  private static Component registerPasswordTooShort;
  private static Component registerPasswordUnsafe;
  private static Component loginSuccessful;
  private static Component sessionExpired;
  private static Component dialogCancelled;
  @Nullable
  private static Title loginSuccessfulTitle;
  @Nullable
  private static MigrationHash migrationHash;

  private final Dao<RegisteredPlayer, String> playerDao;
  private final Player proxyPlayer;
  private final LimboAuth plugin;
  private final boolean dialogsAllowed;
  private final DialogSessionState dialogState = new DialogSessionState();
  private final AtomicBoolean active = new AtomicBoolean(true);
  private final AtomicBoolean submissionInFlight = new AtomicBoolean();
  private final AtomicBoolean eventStarted = new AtomicBoolean();
  private final AtomicBoolean completionStarted = new AtomicBoolean();

  private final long joinTime = System.currentTimeMillis();
  private final BossBar bossBar = BossBar.bossBar(
      Component.empty(),
      1.0F,
      bossbarColor,
      bossbarOverlay
  );
  private final boolean loginOnlyByMod = Settings.IMP.MAIN.MOD.ENABLED && Settings.IMP.MAIN.MOD.LOGIN_ONLY_BY_MOD;

  @Nullable
  private volatile RegisteredPlayer playerInfo;

  private volatile ScheduledFuture<?> authMainTask;

  private LimboPlayer player;
  private final AuthenticationAttemptTracker attempts =
      new AuthenticationAttemptTracker(Settings.IMP.MAIN.LOGIN_ATTEMPTS);
  private volatile boolean totpState;
  private volatile boolean dialogEnabled;
  private volatile String tempPassword;
  private boolean tokenReceived;

  public AuthSessionHandler(Dao<RegisteredPlayer, String> playerDao, Player proxyPlayer, LimboAuth plugin, @Nullable RegisteredPlayer playerInfo) {
    this(playerDao, proxyPlayer, plugin, playerInfo, true);
  }

  public AuthSessionHandler(Dao<RegisteredPlayer, String> playerDao, Player proxyPlayer,
      LimboAuth plugin, @Nullable RegisteredPlayer playerInfo, boolean dialogsAllowed) {
    this.playerDao = playerDao;
    this.proxyPlayer = proxyPlayer;
    this.plugin = plugin;
    this.playerInfo = playerInfo;
    this.dialogsAllowed = dialogsAllowed;
  }

  @Override
  public void onSpawn(Limbo server, LimboPlayer player) {
    this.player = player;

    if (Settings.IMP.MAIN.DISABLE_FALLING) {
      this.player.disableFalling();
    } else {
      this.player.enableFalling();
    }

    this.plugin.executeAsync(this::prepareAuthenticationSession);
  }

  private void prepareAuthenticationSession() {
    if (!this.active.get()) {
      return;
    }
    if (this.playerInfo == null) {
      try {
        String ip = this.proxyPlayer.getRemoteAddress().getAddress().getHostAddress();
        List<RegisteredPlayer> alreadyRegistered = this.playerDao.queryForEq(RegisteredPlayer.IP_FIELD, ip);
        if (alreadyRegistered != null) {
          int sizeOfValidRegistrations = alreadyRegistered.size();
          if (Settings.IMP.MAIN.IP_LIMIT_VALID_TIME > 0) {
            for (RegisteredPlayer registeredPlayer : alreadyRegistered.stream()
                .filter(registeredPlayer -> registeredPlayer.getRegDate() < System.currentTimeMillis() - Settings.IMP.MAIN.IP_LIMIT_VALID_TIME)
                .collect(Collectors.toList())) {
              registeredPlayer.setIP("");
              this.playerDao.update(registeredPlayer);
              --sizeOfValidRegistrations;
            }
          }

          if (sizeOfValidRegistrations >= Settings.IMP.MAIN.IP_LIMIT_REGISTRATIONS) {
            this.active.set(false);
            this.dialogState.close();
            this.proxyPlayer.disconnect(ipLimitKick);
            return;
          }
        }
      } catch (SQLException e) {
        this.databaseFailure(e);
        return;
      }
    } else {
      if (!this.proxyPlayer.getUsername().equals(this.playerInfo.getNickname())) {
        this.active.set(false);
        this.dialogState.close();
        this.proxyPlayer.disconnect(LimboAuth.getSerializer().deserialize(
            MessageFormat.format(wrongNicknameCaseKick, this.playerInfo.getNickname(), this.proxyPlayer.getUsername()))
        );
        return;
      }

      this.plugin.addAuthenticatingPlayer(this.player.getProxyPlayer().getUsername(), this);
    }

    if (this.active.get()) {
      this.player.getScheduledExecutor().execute(this::startAuthenticationSession);
    }
  }

  private void startAuthenticationSession() {
    if (!this.active.get()) {
      return;
    }
    Serializer serializer = LimboAuth.getSerializer();
    boolean bossBarEnabled = !this.loginOnlyByMod && Settings.IMP.MAIN.ENABLE_BOSSBAR;
    int authTime = Settings.IMP.MAIN.AUTH_TIME;
    float multiplier = 1000.0F / authTime;
    this.authMainTask = this.player.getScheduledExecutor().scheduleWithFixedDelay(() -> {
      if (System.currentTimeMillis() - this.joinTime > authTime) {
        if (this.active.compareAndSet(true, false)) {
          this.dialogState.close();
          this.clearDialog();
          this.proxyPlayer.disconnect(timesUp);
        }
      } else {
        if (bossBarEnabled) {
          float secondsLeft = (authTime - (System.currentTimeMillis() - this.joinTime)) / 1000.0F;
          this.bossBar.name(serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.BOSSBAR, (int) secondsLeft)));
          // It's possible, that the progress value can overcome 1, e.g. 1.0000001.
          this.bossBar.progress(Math.min(1.0F, secondsLeft * multiplier));
        }
      }
    }, 0, 1, TimeUnit.SECONDS);
    if (!this.active.get()) {
      this.authMainTask.cancel(true);
      return;
    }

    if (bossBarEnabled) {
      this.proxyPlayer.showBossBar(this.bossBar);
    }

    if (!this.loginOnlyByMod) {
      this.dialogEnabled = this.shouldUseDialog();
      if (this.dialogEnabled) {
        this.showDialog(null);
      } else {
        this.sendMessage(true);
      }
    }
  }

  @Override
  public void onChat(String message) {
    if (this.loginOnlyByMod || !this.active.get()) {
      return;
    }

    if (!LimboAuth.RATELIMITER.attempt(this.proxyPlayer.getRemoteAddress().getAddress())) {
      this.proxyPlayer.sendMessage(AuthSessionHandler.ratelimited);
      return;
    }

    String[] args = message.split(" ");
    if (args.length != 0 && this.checkArgsLength(args.length)) {
      Command command = Command.parse(args[0]);
      if (command == Command.REGISTER && !this.totpState && this.playerInfo == null) {
        this.submitRegistration(args[1], args.length > 2 ? args[2] : null);
        return;
      } else if (command == Command.LOGIN && !this.totpState && this.playerInfo != null) {
        this.submitLogin(args[1]);
        return;
      } else if (command == Command.TOTP && this.totpState && this.playerInfo != null) {
        this.submitTotp(args[1]);
        return;
      }
    }

    this.sendMessage(false);
  }

  @Override
  public void onGeneric(Object packet) {
    if (packet instanceof DialogResponsePacket dialogResponse) {
      this.handleDialogResponse(dialogResponse);
      return;
    }

    if (Settings.IMP.MAIN.MOD.ENABLED && packet instanceof PluginMessagePacket) {
      PluginMessagePacket pluginMessage = (PluginMessagePacket) packet;
      String channel = pluginMessage.getChannel();

      if (channel.equals("MC|Brand") || channel.equals("minecraft:brand")) {
        // Minecraft can't handle the plugin message immediately after going to the PLAY
        // state, so we have to postpone sending it
        if (Settings.IMP.MAIN.MOD.ENABLED) {
          this.proxyPlayer.sendPluginMessage(this.plugin.getChannelIdentifier(this.proxyPlayer), new byte[0]);
        }
      } else if (channel.equals(this.plugin.getChannelIdentifier(this.proxyPlayer).getId())) {
        if (this.tokenReceived) {
          this.checkBruteforceAttempts();
          this.proxyPlayer.disconnect(Component.empty());
          return;
        }

        this.tokenReceived = true;

        if (this.playerInfo == null) {
          return;
        }

        ByteBuf data = pluginMessage.content();

        if (data.readableBytes() < 16) {
          this.checkBruteforceAttempts();
          this.proxyPlayer.sendMessage(sessionExpired);
          return;
        }

        long issueTime = data.readLong();
        long hash = data.readLong();

        if (this.playerInfo.getTokenIssuedAt() > issueTime) {
          this.proxyPlayer.sendMessage(sessionExpired);
          return;
        }

        byte[] lowercaseNicknameSerialized = this.playerInfo.getLowercaseNickname().getBytes(StandardCharsets.UTF_8);
        long correctHash = SipHasher.init(Settings.IMP.MAIN.MOD.VERIFY_KEY)
            .update(lowercaseNicknameSerialized)
            .update(Longs.toByteArray(issueTime))
            .digest();

        if (hash != correctHash) {
          this.checkBruteforceAttempts();
          this.proxyPlayer.sendMessage(sessionExpired);
          return;
        }

        this.finishAuth();
      }
    }
  }

  private void handleDialogResponse(DialogResponsePacket packet) {
    if (!this.active.get() || !this.dialogEnabled) {
      return;
    }

    Response response = this.dialogState.accept(packet.getAction());
    if (response.type() == ResponseType.IGNORED) {
      return;
    }
    if (response.type() == ResponseType.CANCEL) {
      this.handleDialogCancellation();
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

  private void handleDialogCancellation() {
    switch (Settings.IMP.MAIN.DIALOG.CANCEL_ACTION) {
      case DISCONNECT -> {
        this.active.set(false);
        this.clearDialog();
        this.proxyPlayer.disconnect(dialogCancelled);
      }
      case COMMANDS -> {
        this.dialogEnabled = false;
        this.clearDialog();
        this.sendMessage(true);
      }
      case REOPEN -> this.showDialog(Settings.IMP.MAIN.STRINGS.DIALOG_CANCELLED);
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
        this.registrationFailed(error);
        return;
      }

      this.saveTempPassword(password);
      RegisteredPlayer registeredPlayer = new RegisteredPlayer(this.proxyPlayer).setPassword(password);
      if (!this.active.get()) {
        return;
      }

      try {
        this.playerDao.create(registeredPlayer);
        this.playerInfo = registeredPlayer;
      } catch (SQLException e) {
        this.databaseFailure(e);
        return;
      }
      if (!this.active.get()) {
        return;
      }

      this.proxyPlayer.sendMessage(registerSuccessful);
      if (registerSuccessfulTitle != null) {
        this.proxyPlayer.showTitle(registerSuccessfulTitle);
      }

      this.eventStarted.set(true);
      this.plugin.getServer().getEventManager()
          .fire(new PostRegisterEvent(this::finishAuth, this.player, this.playerInfo, this.tempPassword))
          .thenAcceptAsync(this::finishAuth);
    });
  }

  private void submitLogin(String password) {
    this.startSubmission(() -> {
      RegisteredPlayer currentPlayerInfo = this.playerInfo;
      boolean correct = currentPlayerInfo != null && !password.isEmpty()
          && checkPassword(password, currentPlayerInfo, this.playerDao);
      if (!this.active.get()) {
        return;
      }

      if (correct) {
        this.saveTempPassword(password);
        if (currentPlayerInfo.getTotpToken().isEmpty()) {
          this.finishLogin();
        } else {
          this.totpState = true;
          if (this.dialogEnabled) {
            this.showDialog(null);
          } else {
            this.sendMessage(true);
          }
        }
      } else if (this.attempts.recordFailure() != 0) {
        int remainingAttempts = this.attempts.remaining();
        this.proxyPlayer.sendMessage(loginWrongPassword[remainingAttempts - 1]);
        if (this.checkBruteforceAttempts() && this.dialogEnabled) {
          this.showDialog(MessageFormat.format(
              Settings.IMP.MAIN.STRINGS.DIALOG_WRONG_PASSWORD, remainingAttempts));
        }
      } else {
        this.active.set(false);
        this.clearDialog();
        this.proxyPlayer.disconnect(loginWrongPasswordKick);
      }
    });
  }

  private void submitTotp(String code) {
    this.startSubmission(() -> {
      RegisteredPlayer currentPlayerInfo = this.playerInfo;
      if (currentPlayerInfo != null && TOTP_CODE_VERIFIER.isValidCode(currentPlayerInfo.getTotpToken(), code)) {
        this.finishLogin();
      } else if (this.checkBruteforceAttempts() && this.dialogEnabled) {
        this.showDialog(Settings.IMP.MAIN.STRINGS.DIALOG_TOTP_WRONG);
      } else if (this.active.get()) {
        this.sendMessage(false);
      }
    });
  }

  private void startSubmission(Runnable submission) {
    if (!this.active.get() || this.eventStarted.get()
        || !this.submissionInFlight.compareAndSet(false, true)) {
      return;
    }

    this.dialogState.invalidate();
    this.clearDialog();
    this.plugin.executeAsync(() -> {
      try {
        if (this.active.get()) {
          submission.run();
        }
      } catch (Throwable throwable) {
        this.databaseFailure(throwable);
      } finally {
        this.submissionInFlight.set(false);
      }
    });
  }

  private void registrationFailed(AuthInputValidator.RegistrationError error) {
    Component message;
    String dialogMessage;
    switch (error) {
      case PASSWORD_MISMATCH -> {
        message = registerDifferentPasswords;
        dialogMessage = Settings.IMP.MAIN.STRINGS.DIALOG_PASSWORD_MISMATCH;
      }
      case PASSWORD_TOO_SHORT -> {
        message = registerPasswordTooShort;
        dialogMessage = Settings.IMP.MAIN.STRINGS.DIALOG_PASSWORD_TOO_SHORT;
      }
      case PASSWORD_TOO_LONG -> {
        message = registerPasswordTooLong;
        dialogMessage = Settings.IMP.MAIN.STRINGS.DIALOG_PASSWORD_TOO_LONG;
      }
      case PASSWORD_UNSAFE -> {
        message = registerPasswordUnsafe;
        dialogMessage = Settings.IMP.MAIN.STRINGS.DIALOG_PASSWORD_UNSAFE;
      }
      default -> throw new IllegalStateException("Unexpected registration validation result: " + error);
    }
    if (!this.active.get()) {
      return;
    }
    this.proxyPlayer.sendMessage(message);
    if (this.dialogEnabled) {
      this.showDialog(dialogMessage);
    }
  }

  private boolean shouldUseDialog() {
    Settings.MAIN.DIALOG settings = Settings.IMP.MAIN.DIALOG;
    return this.dialogsAllowed
        && settings.ENABLED
        && settings.DISPLAY_MODE != DialogDisplayMode.COMMANDS
        && settings.DISPLAY_MODE != DialogDisplayMode.PRE_JOIN
        && DialogProtocol.supportsVirtualLimbo(this.proxyPlayer)
        && !this.plugin.isFloodgatePlayer(this.proxyPlayer);
  }

  private void showDialog(@Nullable String error) {
    if (!this.active.get() || !this.dialogEnabled) {
      return;
    }

    try {
      DialogKind kind = this.totpState ? DialogKind.TOTP
          : this.playerInfo == null ? DialogKind.REGISTER : DialogKind.LOGIN;
      boolean includeCancel = Settings.IMP.MAIN.DIALOG.SHOW_CANCEL_BUTTON;
      PendingDialog pending = this.dialogState.open(kind, includeCancel);
      DialogShowPacket packet = new DialogShowPacket(DialogFactory.create(
          kind,
          pending,
          Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD,
          Settings.IMP.MAIN.MAX_PASSWORD_LENGTH,
          Settings.IMP.MAIN.DIALOG.ALLOW_CLOSE_WITH_ESCAPE,
          error
      ));
      this.player.getScheduledExecutor().execute(() -> {
        if (this.active.get() && this.dialogState.isPending(pending)) {
          this.player.writePacketAndFlush(packet);
        }
      });
    } catch (RuntimeException exception) {
      this.dialogEnabled = false;
      this.dialogState.invalidate();
      if (Settings.IMP.MAIN.DIALOG.FALLBACK_TO_COMMANDS && this.active.get()) {
        this.sendMessage(true);
      }
    }
  }

  private void clearDialog() {
    if (this.player == null || !DialogProtocol.supportsVirtualLimbo(this.proxyPlayer)) {
      return;
    }
    this.player.getScheduledExecutor().execute(() -> this.player.writePacketAndFlush(DialogClearPacket.INSTANCE));
  }

  private void databaseFailure(Throwable throwable) {
    if (this.active.compareAndSet(true, false)) {
      this.dialogState.close();
      this.clearDialog();
      this.proxyPlayer.disconnect(databaseErrorKick);
    }
    if (throwable instanceof RuntimeException runtimeException) {
      throw runtimeException;
    }
    throw new SQLRuntimeException(throwable instanceof SQLException sqlException
        ? sqlException : new SQLException("Authentication task failed", throwable));
  }

  private static String valueOrEmpty(@Nullable String value) {
    return value == null ? "" : value;
  }

  private boolean checkBruteforceAttempts() {
    this.plugin.incrementBruteforceAttempts(this.proxyPlayer.getRemoteAddress().getAddress());
    if (this.plugin.getBruteforceAttempts(this.proxyPlayer.getRemoteAddress().getAddress()) >= Settings.IMP.MAIN.BRUTEFORCE_MAX_ATTEMPTS) {
      this.active.set(false);
      this.dialogState.close();
      this.clearDialog();
      this.proxyPlayer.disconnect(loginWrongPasswordKick);
      return false;
    }
    return true;
  }

  private void saveTempPassword(String password) {
    this.tempPassword = password;
  }

  @Override
  public void onDisconnect() {
    this.active.set(false);
    this.dialogState.close();
    this.tempPassword = null;
    if (this.authMainTask != null) {
      this.authMainTask.cancel(true);
    }

    this.proxyPlayer.hideBossBar(this.bossBar);
    if (this.player != null) {
      this.plugin.removeAuthenticatingPlayer(this.player.getProxyPlayer().getUsername());
    }
  }

  private void sendMessage(boolean sendTitle) {
    if (this.totpState) {
      this.proxyPlayer.sendMessage(totp);
      if (sendTitle && totpTitle != null) {
        this.proxyPlayer.showTitle(totpTitle);
      }
    } else if (this.playerInfo == null) {
      this.proxyPlayer.sendMessage(register);
      if (sendTitle && registerTitle != null) {
        this.proxyPlayer.showTitle(registerTitle);
      }
    } else {
      this.proxyPlayer.sendMessage(login[this.attempts.remaining() - 1]);
      if (sendTitle && loginTitle != null) {
        this.proxyPlayer.showTitle(loginTitle);
      }
    }
  }

  private boolean checkArgsLength(int argsLength) {
    if (this.playerInfo == null && Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD) {
      return argsLength == 3;
    } else {
      return argsLength == 2;
    }
  }

  public void finishLogin() {
    if (!this.active.get() || !this.eventStarted.compareAndSet(false, true)) {
      return;
    }
    this.dialogState.invalidate();
    this.clearDialog();
    this.proxyPlayer.sendMessage(loginSuccessful);
    if (loginSuccessfulTitle != null) {
      this.proxyPlayer.showTitle(loginSuccessfulTitle);
    }

    this.plugin.clearBruteforceAttempts(this.proxyPlayer.getRemoteAddress().getAddress());

    this.plugin.getServer().getEventManager()
        .fire(new PostAuthorizationEvent(this::finishAuth, this.player, this.playerInfo, this.tempPassword))
        .thenAcceptAsync(this::finishAuth);
  }

  private void finishAuth(TaskEvent event) {
    if (!this.active.get()) {
      return;
    }
    if (event.getResult() == TaskEvent.Result.CANCEL) {
      this.active.set(false);
      this.dialogState.close();
      this.clearDialog();
      this.proxyPlayer.disconnect(event.getReason());
      return;
    } else if (event.getResult() == TaskEvent.Result.WAIT) {
      return;
    }

    this.finishAuth();
  }

  private void finishAuth() {
    if (!this.active.get() || !this.completionStarted.compareAndSet(false, true)) {
      return;
    }
    this.dialogState.close();
    this.clearDialog();
    if (Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.CLEAR_AFTER_LOGIN) {
      this.proxyPlayer.clearTitle();
    }

    try {
      this.plugin.updateLoginData(this.proxyPlayer);
    } catch (SQLException e) {
      throw new SQLRuntimeException(e);
    } catch (Throwable e) {
      e.printStackTrace();
    }

    if (this.active.get()) {
      this.plugin.cacheAuthUser(this.proxyPlayer);
      this.tempPassword = null;
      this.player.disconnect();
    }
  }

  public static void reload() {
    Serializer serializer = LimboAuth.getSerializer();
    AuthSessionHandler.ratelimited = serializer.deserialize(Settings.IMP.MAIN.STRINGS.RATELIMITED);
    dialogCancelled = serializer.deserialize(Settings.IMP.MAIN.STRINGS.DIALOG_CANCELLED);
    bossbarColor = Settings.IMP.MAIN.BOSSBAR_COLOR;
    bossbarOverlay = Settings.IMP.MAIN.BOSSBAR_OVERLAY;
    ipLimitKick = serializer.deserialize(Settings.IMP.MAIN.STRINGS.IP_LIMIT_KICK);
    databaseErrorKick = serializer.deserialize(Settings.IMP.MAIN.STRINGS.DATABASE_ERROR_KICK);
    wrongNicknameCaseKick = Settings.IMP.MAIN.STRINGS.WRONG_NICKNAME_CASE_KICK;
    timesUp = serializer.deserialize(Settings.IMP.MAIN.STRINGS.TIMES_UP);
    registerSuccessful = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL);
    if (Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL_SUBTITLE.isEmpty()) {
      registerSuccessfulTitle = null;
    } else {
      registerSuccessfulTitle = Title.title(
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL_TITLE),
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL_SUBTITLE),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }
    int loginAttempts = Settings.IMP.MAIN.LOGIN_ATTEMPTS;
    loginWrongPassword = new Component[loginAttempts];
    for (int i = 0; i < loginAttempts; ++i) {
      loginWrongPassword[i] = serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.LOGIN_WRONG_PASSWORD, i + 1));
    }
    loginWrongPasswordKick = serializer.deserialize(Settings.IMP.MAIN.STRINGS.LOGIN_WRONG_PASSWORD_KICK);
    totp = serializer.deserialize(Settings.IMP.MAIN.STRINGS.TOTP);
    if (Settings.IMP.MAIN.STRINGS.TOTP_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.TOTP_SUBTITLE.isEmpty()) {
      totpTitle = null;
    } else {
      totpTitle = Title.title(
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.TOTP_TITLE),
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.TOTP_SUBTITLE),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }
    register = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER);
    if (Settings.IMP.MAIN.STRINGS.REGISTER_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.REGISTER_SUBTITLE.isEmpty()) {
      registerTitle = null;
    } else {
      registerTitle = Title.title(
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_TITLE),
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_SUBTITLE),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }
    login = new Component[loginAttempts];
    for (int i = 0; i < loginAttempts; ++i) {
      login[i] = serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.LOGIN, i + 1));
    }
    if (Settings.IMP.MAIN.STRINGS.LOGIN_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.LOGIN_SUBTITLE.isEmpty()) {
      loginTitle = null;
    } else {
      loginTitle = Title.title(
          serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.LOGIN_TITLE, loginAttempts)),
          serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.LOGIN_SUBTITLE, loginAttempts)),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }
    registerDifferentPasswords = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_DIFFERENT_PASSWORDS);
    registerPasswordTooLong = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_PASSWORD_TOO_LONG);
    registerPasswordTooShort = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_PASSWORD_TOO_SHORT);
    registerPasswordUnsafe = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_PASSWORD_UNSAFE);
    loginSuccessful = serializer.deserialize(Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL);
    sessionExpired = serializer.deserialize(Settings.IMP.MAIN.STRINGS.MOD_SESSION_EXPIRED);
    if (Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL_SUBTITLE.isEmpty()) {
      loginSuccessfulTitle = null;
    } else {
      loginSuccessfulTitle = Title.title(
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL_TITLE),
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL_SUBTITLE),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }

    migrationHash = Settings.IMP.MAIN.MIGRATION_HASH;
  }

  public static boolean checkPassword(String password, RegisteredPlayer player, Dao<RegisteredPlayer, String> playerDao) {
    String hash = player.getHash();
    boolean isCorrect = HASH_VERIFIER.verify(
        password.getBytes(StandardCharsets.UTF_8),
        hash.replace("BCRYPT$", "$2a$").getBytes(StandardCharsets.UTF_8)
    ).verified;

    if (!isCorrect && migrationHash != null) {
      isCorrect = migrationHash.checkPassword(hash, password);
      if (isCorrect) {
        player.setPassword(password);
        try {
          playerDao.update(player);
        } catch (SQLException e) {
          throw new SQLRuntimeException(e);
        }
      }
    }

    return isCorrect;
  }

  public static RegisteredPlayer fetchInfo(Dao<RegisteredPlayer, String> playerDao, UUID uuid) {
    try {
      List<RegisteredPlayer> playerList = playerDao.queryForEq(RegisteredPlayer.PREMIUM_UUID_FIELD, uuid.toString());
      return (playerList != null ? playerList.size() : 0) == 0 ? null : playerList.get(0);
    } catch (SQLException e) {
      throw new SQLRuntimeException(e);
    }
  }

  public static RegisteredPlayer fetchInfo(Dao<RegisteredPlayer, String> playerDao, String nickname) {
    return AuthSessionHandler.fetchInfoLowercased(playerDao, nickname.toLowerCase(Locale.ROOT));
  }

  public static RegisteredPlayer fetchInfoLowercased(Dao<RegisteredPlayer, String> playerDao, String nickname) {
    try {
      List<RegisteredPlayer> playerList = playerDao.queryForEq(RegisteredPlayer.LOWERCASE_NICKNAME_FIELD, nickname);
      return (playerList != null ? playerList.size() : 0) == 0 ? null : playerList.get(0);
    } catch (SQLException e) {
      throw new SQLRuntimeException(e);
    }
  }

  /**
   * Use {@link RegisteredPlayer#genHash(String)} or {@link RegisteredPlayer#setPassword}
   */
  @Deprecated()
  public static String genHash(String password) {
    return HASHER.hashToString(Settings.IMP.MAIN.BCRYPT_COST, password.toCharArray());
  }


  private enum Command {

    INVALID,
    REGISTER,
    LOGIN,
    TOTP;

    static Command parse(String command) {
      if (Settings.IMP.MAIN.REGISTER_COMMAND.contains(command)) {
        return Command.REGISTER;
      } else if (Settings.IMP.MAIN.LOGIN_COMMAND.contains(command)) {
        return Command.LOGIN;
      } else if (Settings.IMP.MAIN.TOTP_COMMAND.contains(command)) {
        return Command.TOTP;
      } else {
        return Command.INVALID;
      }
    }
  }
}
