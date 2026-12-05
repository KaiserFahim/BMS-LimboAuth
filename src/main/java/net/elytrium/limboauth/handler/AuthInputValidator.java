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

import java.util.Set;
import org.checkerframework.checker.nullness.qual.Nullable;

public final class AuthInputValidator {

  private AuthInputValidator() {
  }

  public static RegistrationError validateRegistration(String password, @Nullable String confirmation,
      boolean requireConfirmation, int minimumLength, int maximumLength,
      boolean checkStrength, Set<String> unsafePasswords) {
    if (requireConfirmation && !password.equals(confirmation)) {
      return RegistrationError.PASSWORD_MISMATCH;
    }
    if (password.length() < minimumLength) {
      return RegistrationError.PASSWORD_TOO_SHORT;
    }
    if (password.length() > maximumLength) {
      return RegistrationError.PASSWORD_TOO_LONG;
    }
    if (checkStrength && unsafePasswords.contains(password)) {
      return RegistrationError.PASSWORD_UNSAFE;
    }
    return RegistrationError.NONE;
  }

  public enum RegistrationError {
    NONE,
    PASSWORD_MISMATCH,
    PASSWORD_TOO_SHORT,
    PASSWORD_TOO_LONG,
    PASSWORD_UNSAFE
  }
}
