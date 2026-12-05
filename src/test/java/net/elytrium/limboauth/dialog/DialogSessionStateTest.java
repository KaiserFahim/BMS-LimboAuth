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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import net.elytrium.limboauth.dialog.DialogSessionState.DialogKind;
import net.elytrium.limboauth.dialog.DialogSessionState.PendingDialog;
import net.elytrium.limboauth.dialog.DialogSessionState.ResponseType;
import org.junit.jupiter.api.Test;

class DialogSessionStateTest {

  @Test
  void acceptsOneSubmissionAndIgnoresDuplicates() {
    DialogSessionState state = new DialogSessionState();
    PendingDialog dialog = state.open(DialogKind.LOGIN, true);

    assertEquals(ResponseType.SUBMIT, state.accept(dialog.submitAction()).type());
    assertEquals(ResponseType.IGNORED, state.accept(dialog.submitAction()).type());
  }

  @Test
  void ignoresAStaleSubmissionAfterRetryDialogOpens() {
    DialogSessionState state = new DialogSessionState();
    PendingDialog oldDialog = state.open(DialogKind.LOGIN, true);
    PendingDialog retryDialog = state.open(DialogKind.LOGIN, true);

    assertEquals(ResponseType.IGNORED, state.accept(oldDialog.submitAction()).type());
    assertTrue(state.isPending(retryDialog));
    assertEquals(ResponseType.SUBMIT, state.accept(retryDialog.submitAction()).type());
  }

  @Test
  void distinguishesCancellationFromAuthentication() {
    DialogSessionState state = new DialogSessionState();
    PendingDialog dialog = state.open(DialogKind.REGISTER, true);

    assertEquals(ResponseType.CANCEL, state.accept(dialog.cancelAction()).type());
  }

  @Test
  void closeModelsTimeoutOrDisconnectionAndRejectsLateResponses() {
    DialogSessionState state = new DialogSessionState();
    PendingDialog dialog = state.open(DialogKind.TOTP, true);

    state.close();

    assertEquals(ResponseType.IGNORED, state.accept(dialog.submitAction()).type());
    assertThrows(IllegalStateException.class, () -> state.open(DialogKind.TOTP, true));
  }
}
