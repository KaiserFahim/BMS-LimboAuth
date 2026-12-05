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

import org.checkerframework.checker.nullness.qual.Nullable;

public final class DialogSessionState {

  private long generation;
  private PendingDialog pending;
  private boolean closed;

  public synchronized PendingDialog open(DialogKind kind, boolean includeCancel) {
    if (this.closed) {
      throw new IllegalStateException("Dialog session is closed");
    }

    long currentGeneration = ++this.generation;
    String base = "limboauth:dialog/" + kind.name().toLowerCase() + "/" + currentGeneration;
    this.pending = new PendingDialog(kind, base + "/submit", includeCancel ? base + "/cancel" : null);
    return this.pending;
  }

  public synchronized Response accept(String action) {
    if (this.closed || this.pending == null) {
      return Response.ignored();
    }

    PendingDialog current = this.pending;
    if (current.submitAction().equals(action)) {
      this.pending = null;
      return new Response(ResponseType.SUBMIT, current.kind());
    }
    String cancelAction = current.cancelAction();
    if (cancelAction != null && cancelAction.equals(action)) {
      this.pending = null;
      return new Response(ResponseType.CANCEL, current.kind());
    }
    return Response.ignored();
  }

  public synchronized void invalidate() {
    this.pending = null;
  }

  public synchronized boolean isPending(PendingDialog candidate) {
    return !this.closed && candidate.equals(this.pending);
  }

  public synchronized void close() {
    this.closed = true;
    this.pending = null;
  }

  public synchronized boolean isClosed() {
    return this.closed;
  }

  public enum DialogKind {
    LOGIN,
    REGISTER,
    TOTP
  }

  public enum ResponseType {
    SUBMIT,
    CANCEL,
    IGNORED
  }

  public record PendingDialog(DialogKind kind, String submitAction, @Nullable String cancelAction) {
  }

  public record Response(ResponseType type, @Nullable DialogKind kind) {

    private static Response ignored() {
      return new Response(ResponseType.IGNORED, null);
    }
  }
}
