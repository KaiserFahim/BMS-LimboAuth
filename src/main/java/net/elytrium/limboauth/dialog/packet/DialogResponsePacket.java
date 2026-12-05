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

package net.elytrium.limboauth.dialog.packet;

import com.velocitypowered.api.network.ProtocolVersion;
import com.velocitypowered.proxy.connection.MinecraftSessionHandler;
import com.velocitypowered.proxy.protocol.MinecraftPacket;
import com.velocitypowered.proxy.protocol.ProtocolUtils;
import io.netty.buffer.ByteBuf;
import io.netty.handler.codec.DecoderException;
import net.kyori.adventure.nbt.BinaryTag;
import net.kyori.adventure.nbt.BinaryTagIO;
import net.kyori.adventure.nbt.BinaryTagTypes;
import net.kyori.adventure.nbt.CompoundBinaryTag;
import org.checkerframework.checker.nullness.qual.Nullable;

public final class DialogResponsePacket implements MinecraftPacket {

  private static final int MAX_PAYLOAD_SIZE = 1 << 16;

  private String action = "";
  @Nullable
  private CompoundBinaryTag payload;

  @Override
  public void decode(ByteBuf buf, ProtocolUtils.Direction direction, ProtocolVersion protocolVersion) {
    this.action = ProtocolUtils.readString(buf);
    int payloadLength = ProtocolUtils.readVarInt(buf);
    if (payloadLength < 0 || payloadLength > MAX_PAYLOAD_SIZE || payloadLength > buf.readableBytes()) {
      throw new DecoderException("Invalid dialog response payload length: " + payloadLength);
    }

    if (payloadLength == 0) {
      return;
    }

    ByteBuf payloadBuffer = buf.readSlice(payloadLength);
    BinaryTag tag = ProtocolUtils.readBinaryTag(payloadBuffer, protocolVersion, BinaryTagIO.reader());
    if (tag.type() == BinaryTagTypes.END) {
      return;
    }
    if (!(tag instanceof CompoundBinaryTag compound)) {
      throw new DecoderException("Dialog response payload is not a compound tag");
    }
    if (payloadBuffer.isReadable()) {
      throw new DecoderException("Trailing data in dialog response payload");
    }
    this.payload = compound;
  }

  @Override
  public void encode(ByteBuf buf, ProtocolUtils.Direction direction, ProtocolVersion protocolVersion) {
    throw new UnsupportedOperationException("Serverbound packet");
  }

  @Override
  public boolean handle(MinecraftSessionHandler handler) {
    handler.handleGeneric(this);
    return true;
  }

  public String getAction() {
    return this.action;
  }

  @Nullable
  public String getText(String key) {
    if (this.payload == null || !this.payload.contains(key, BinaryTagTypes.STRING)) {
      return null;
    }
    return this.payload.getString(key);
  }

  @Override
  public int decodeExpectedMaxLength(ByteBuf buf, ProtocolUtils.Direction direction, ProtocolVersion version) {
    return MAX_PAYLOAD_SIZE + 512;
  }
}
