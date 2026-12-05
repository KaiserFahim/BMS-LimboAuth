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

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.velocitypowered.api.network.ProtocolVersion;
import com.velocitypowered.proxy.protocol.ProtocolUtils;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import net.elytrium.limboauth.dialog.packet.DialogResponsePacket;
import net.elytrium.limboauth.dialog.packet.DialogShowPacket;
import net.kyori.adventure.nbt.BinaryTag;
import net.kyori.adventure.nbt.BinaryTagIO;
import net.kyori.adventure.nbt.CompoundBinaryTag;
import org.junit.jupiter.api.Test;

class DialogPacketCodecTest {

  @Test
  void encodesAnInlinePlayStateDialog() {
    CompoundBinaryTag dialog = CompoundBinaryTag.builder()
        .putString("type", "minecraft:notice")
        .putString("title", "Login")
        .build();
    ByteBuf buffer = Unpooled.buffer();

    new DialogShowPacket(dialog).encode(
        buffer, ProtocolUtils.Direction.CLIENTBOUND, ProtocolVersion.MINECRAFT_1_21_6);

    assertEquals(0, ProtocolUtils.readVarInt(buffer));
    BinaryTag decoded = ProtocolUtils.readBinaryTag(
        buffer, ProtocolVersion.MINECRAFT_1_21_6, BinaryTagIO.reader());
    assertEquals(dialog, decoded);
    assertEquals(0, buffer.readableBytes());
  }

  @Test
  void decodesTextValuesFromABoundedCustomClickResponse() {
    CompoundBinaryTag values = CompoundBinaryTag.builder()
        .putString("password", "not-logged")
        .build();
    ByteBuf encodedValues = Unpooled.buffer();
    ProtocolUtils.writeBinaryTag(encodedValues, ProtocolVersion.MINECRAFT_1_21_6, values);
    ByteBuf packetData = Unpooled.buffer();
    ProtocolUtils.writeString(packetData, "limboauth:dialog/login/1/submit");
    ProtocolUtils.writeVarInt(packetData, encodedValues.readableBytes());
    packetData.writeBytes(encodedValues);

    DialogResponsePacket packet = new DialogResponsePacket();
    packet.decode(packetData, ProtocolUtils.Direction.SERVERBOUND, ProtocolVersion.MINECRAFT_1_21_6);

    assertEquals("limboauth:dialog/login/1/submit", packet.getAction());
    assertEquals("not-logged", packet.getText("password"));
    assertEquals(0, packetData.readableBytes());
  }
}
