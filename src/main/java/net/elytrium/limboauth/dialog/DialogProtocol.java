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

import com.velocitypowered.api.network.ProtocolVersion;
import com.velocitypowered.api.proxy.Player;
import net.elytrium.limboapi.api.Limbo;
import net.elytrium.limboapi.api.protocol.PacketDirection;
import net.elytrium.limboapi.api.protocol.packets.PacketMapping;
import net.elytrium.limboauth.dialog.packet.DialogClearPacket;
import net.elytrium.limboauth.dialog.packet.DialogResponsePacket;
import net.elytrium.limboauth.dialog.packet.DialogShowPacket;
import net.kyori.adventure.nbt.CompoundBinaryTag;

public final class DialogProtocol {

  public static final int MINIMUM_PROTOCOL = 771;
  public static final int MAXIMUM_PROTOCOL = 774;

  private DialogProtocol() {
  }

  public static boolean supports(Player player) {
    return supports(player.getProtocolVersion().getProtocol());
  }

  public static boolean supports(int protocol) {
    return protocol >= MINIMUM_PROTOCOL;
  }

  public static boolean supportsVirtualLimbo(Player player) {
    int protocol = player.getProtocolVersion().getProtocol();
    return protocol >= MINIMUM_PROTOCOL && protocol <= MAXIMUM_PROTOCOL;
  }

  public static void register(Limbo limbo) {
    PacketMapping[] showMappings = {
        new PacketMapping(0x85, ProtocolVersion.MINECRAFT_1_21_6, true),
        new PacketMapping(0x8A, ProtocolVersion.MINECRAFT_1_21_9, true)
    };
    PacketMapping[] clearMappings = {
        new PacketMapping(0x84, ProtocolVersion.MINECRAFT_1_21_6, true),
        new PacketMapping(0x89, ProtocolVersion.MINECRAFT_1_21_9, true)
    };
    PacketMapping[] responseMappings = {
        new PacketMapping(0x41, ProtocolVersion.MINECRAFT_1_21_6, false)
    };

    limbo.registerPacket(PacketDirection.CLIENTBOUND, DialogShowPacket.class,
        () -> new DialogShowPacket(CompoundBinaryTag.empty()), showMappings);
    limbo.registerPacket(PacketDirection.CLIENTBOUND, DialogClearPacket.class,
        () -> DialogClearPacket.INSTANCE, clearMappings);
    limbo.registerPacket(PacketDirection.SERVERBOUND, DialogResponsePacket.class,
        DialogResponsePacket::new, responseMappings);
  }
}
