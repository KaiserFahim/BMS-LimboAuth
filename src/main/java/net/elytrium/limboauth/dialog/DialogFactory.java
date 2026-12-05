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

import java.util.ArrayList;
import java.util.List;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.dialog.DialogSessionState.DialogKind;
import net.elytrium.limboauth.dialog.DialogSessionState.PendingDialog;
import net.kyori.adventure.nbt.BinaryTag;
import net.kyori.adventure.nbt.BinaryTagTypes;
import net.kyori.adventure.nbt.ByteBinaryTag;
import net.kyori.adventure.nbt.CompoundBinaryTag;
import net.kyori.adventure.nbt.IntBinaryTag;
import net.kyori.adventure.nbt.ListBinaryTag;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.checkerframework.checker.nullness.qual.Nullable;

public final class DialogFactory {

  private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();

  private DialogFactory() {
  }

  public static CompoundBinaryTag create(DialogKind kind, PendingDialog pending,
      boolean requireRegistrationConfirmation, int maximumPasswordLength,
      boolean allowCloseWithEscape, @Nullable String error) {
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;

    String title;
    String description;
    String button;
    List<Input> inputs = new ArrayList<>();
    switch (kind) {
      case REGISTER -> {
        title = strings.DIALOG_REGISTER_TITLE;
        description = strings.DIALOG_REGISTER_DESCRIPTION;
        button = strings.DIALOG_REGISTER_BUTTON;
        inputs.add(new Input("password", strings.DIALOG_REGISTER_PASSWORD, maximumPasswordLength));
        if (requireRegistrationConfirmation) {
          inputs.add(new Input("confirmation", strings.DIALOG_REGISTER_CONFIRM_PASSWORD, maximumPasswordLength));
        }
      }
      case TOTP -> {
        title = strings.DIALOG_TOTP_TITLE;
        description = strings.DIALOG_TOTP_DESCRIPTION;
        button = strings.DIALOG_TOTP_BUTTON;
        inputs.add(new Input("code", strings.DIALOG_TOTP_CODE, 16));
      }
      case LOGIN -> {
        title = strings.DIALOG_LOGIN_TITLE;
        description = strings.DIALOG_LOGIN_DESCRIPTION;
        button = strings.DIALOG_LOGIN_BUTTON;
        inputs.add(new Input("password", strings.DIALOG_LOGIN_PASSWORD, maximumPasswordLength));
      }
      default -> throw new IllegalStateException("Unknown dialog kind: " + kind);
    }

    String bodyText = plain(description);
    if (error != null && !error.isBlank()) {
      bodyText = bodyText.isBlank() ? plain(error) : bodyText + "\n\n" + plain(error);
    }

    CompoundBinaryTag.Builder root = CompoundBinaryTag.builder()
        .putString("type", "minecraft:multi_action")
        .putString("title", plain(title))
        .putString("after_action", "wait_for_response");
    if (!allowCloseWithEscape) {
      root.put("can_close_with_escape", ByteBinaryTag.byteBinaryTag((byte) 0));
    }
    if (!bodyText.isBlank()) {
      root.put("body", compoundList(List.of(CompoundBinaryTag.builder()
          .putString("type", "minecraft:plain_message")
          .putString("contents", bodyText)
          .build())));
    }

    List<BinaryTag> inputTags = inputs.stream().map(DialogFactory::input).map(BinaryTag.class::cast).toList();
    root.put("inputs", ListBinaryTag.listBinaryTag(BinaryTagTypes.COMPOUND, inputTags));

    List<BinaryTag> actionTags = new ArrayList<>();
    actionTags.add(button(button, pending.submitAction()));
    String cancelAction = pending.cancelAction();
    if (cancelAction != null) {
      actionTags.add(button(strings.DIALOG_CANCEL_BUTTON, cancelAction));
    }
    root.put("actions", ListBinaryTag.listBinaryTag(BinaryTagTypes.COMPOUND, actionTags));
    return root.build();
  }

  private static CompoundBinaryTag input(Input input) {
    return CompoundBinaryTag.builder()
        .putString("key", input.key())
        .putString("type", "minecraft:text")
        .putString("label", plain(input.label()))
        .put("max_length", IntBinaryTag.intBinaryTag(Math.max(1, Math.min(input.maximumLength(), 1024))))
        .build();
  }

  private static CompoundBinaryTag button(String label, String action) {
    return CompoundBinaryTag.builder()
        .putString("label", plain(label))
        .put("action", CompoundBinaryTag.builder()
            .putString("type", "minecraft:custom")
            .putString("id", action)
            .build())
        .build();
  }

  private static ListBinaryTag compoundList(List<? extends BinaryTag> tags) {
    return ListBinaryTag.listBinaryTag(BinaryTagTypes.COMPOUND, new ArrayList<>(tags));
  }

  private static String plain(String input) {
    return PLAIN.serialize(LimboAuth.getSerializer().deserialize(input));
  }

  private record Input(String key, String label, int maximumLength) {
  }
}
