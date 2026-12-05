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

package net.elytrium.limboauth.dialog;

import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.proxy.connection.MinecraftConnection;
import com.velocitypowered.proxy.connection.client.ConnectedPlayer;
import com.velocitypowered.proxy.network.Connections;
import com.velocitypowered.proxy.protocol.ProtocolUtils;
import com.velocitypowered.proxy.protocol.StateRegistry;
import com.velocitypowered.proxy.protocol.packet.DialogClearPacket;
import com.velocitypowered.proxy.protocol.packet.DialogShowPacket;
import com.velocitypowered.proxy.protocol.packet.ServerboundCustomClickActionPacket;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelPipeline;
import io.netty.util.ReferenceCountUtil;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import net.elytrium.limboauth.dialog.packet.DialogResponsePacket;
import net.kyori.adventure.nbt.BinaryTag;

/**
 * Sends and receives native dialogs while Velocity is holding a connection in
 * Minecraft's configuration state.
 */
public final class ConfigurationDialogTransport {

  private static final String ACTION_PREFIX = "limboauth:dialog/";
  private static final String PIPELINE_PREFIX = "limboauth-prejoin-dialog-";

  private final MinecraftConnection connection;
  private final String pipelineName;
  private final Consumer<DialogResponsePacket> responseConsumer;
  private final Runnable disconnectHandler;
  private final Runnable failureHandler;
  private final AtomicBoolean installed = new AtomicBoolean();
  private final AtomicBoolean closed = new AtomicBoolean();

  public ConfigurationDialogTransport(Player player,
      Consumer<DialogResponsePacket> responseConsumer,
      Runnable disconnectHandler, Runnable failureHandler) {
    this.connection = ((ConnectedPlayer) player).getConnection();
    this.pipelineName = PIPELINE_PREFIX + Integer.toUnsignedString(System.identityHashCode(this), 36);
    this.responseConsumer = responseConsumer;
    this.disconnectHandler = disconnectHandler;
    this.failureHandler = failureHandler;
  }

  /**
   * Installs the response interceptor without replacing Velocity or LimboAPI's
   * active session handler.
   *
   * @return a future containing whether the configuration transport was installed
   */
  public CompletableFuture<Boolean> install() {
    CompletableFuture<Boolean> result = new CompletableFuture<>();
    this.connection.eventLoop().execute(() -> {
      if (this.closed.get() || this.connection.isClosed()
          || this.connection.getState() != StateRegistry.CONFIG) {
        result.complete(false);
        return;
      }

      try {
        ChannelPipeline pipeline = this.connection.getChannel().pipeline();
        if (pipeline.get(this.pipelineName) == null) {
          pipeline.addBefore(Connections.HANDLER, this.pipelineName, new ResponseInterceptor());
        }
        this.installed.set(true);
        this.connection.getChannel().closeFuture().addListener(ignored -> this.disconnectHandler.run());
        result.complete(true);
      } catch (RuntimeException exception) {
        result.completeExceptionally(exception);
      }
    });
    return result;
  }

  public void show(BinaryTag dialog) {
    this.connection.eventLoop().execute(() -> {
      if (!this.isUsable()) {
        this.failureHandler.run();
        return;
      }

      ByteBuf encodedDialog = Unpooled.buffer();
      try {
        ProtocolUtils.writeBinaryTag(encodedDialog, this.connection.getProtocolVersion(), dialog);
        DialogShowPacket packet = new DialogShowPacket(StateRegistry.CONFIG);
        packet.decode(encodedDialog, ProtocolUtils.Direction.CLIENTBOUND,
            this.connection.getProtocolVersion());
        this.connection.write(packet);
      } catch (RuntimeException exception) {
        this.failureHandler.run();
      } finally {
        encodedDialog.release();
      }
    });
  }

  public void close() {
    if (!this.closed.compareAndSet(false, true)) {
      return;
    }

    this.connection.eventLoop().execute(() -> {
      if (!this.connection.isClosed() && this.connection.getState() == StateRegistry.CONFIG) {
        this.connection.write(DialogClearPacket.INSTANCE);
      }
      ChannelPipeline pipeline = this.connection.getChannel().pipeline();
      if (pipeline.get(this.pipelineName) != null) {
        pipeline.remove(this.pipelineName);
      }
      this.installed.set(false);
    });
  }

  private boolean isUsable() {
    return this.installed.get() && !this.closed.get() && !this.connection.isClosed()
        && this.connection.getState() == StateRegistry.CONFIG;
  }

  private final class ResponseInterceptor extends ChannelInboundHandlerAdapter {

    @Override
    public void channelRead(ChannelHandlerContext context, Object message) throws Exception {
      if (!(message instanceof ServerboundCustomClickActionPacket clickPacket)
          || ConfigurationDialogTransport.this.closed.get()) {
        super.channelRead(context, message);
        return;
      }

      DialogResponsePacket response = new DialogResponsePacket();
      try {
        response.decode(clickPacket.content().duplicate(), ProtocolUtils.Direction.SERVERBOUND,
            ConfigurationDialogTransport.this.connection.getProtocolVersion());
      } catch (RuntimeException exception) {
        super.channelRead(context, message);
        return;
      }

      if (!response.getAction().startsWith(ACTION_PREFIX)) {
        super.channelRead(context, message);
        return;
      }

      ReferenceCountUtil.release(message);
      ConfigurationDialogTransport.this.responseConsumer.accept(response);
    }
  }
}
