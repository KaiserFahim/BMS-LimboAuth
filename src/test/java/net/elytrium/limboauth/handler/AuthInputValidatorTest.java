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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Set;
import org.junit.jupiter.api.Test;

class AuthInputValidatorTest {

  @Test
  void acceptsValidRegistrationWithAndWithoutConfirmation() {
    assertEquals(AuthInputValidator.RegistrationError.NONE,
        validate("suitable-password", "suitable-password", true));
    assertEquals(AuthInputValidator.RegistrationError.NONE,
        validate("suitable-password", null, false));
  }

  @Test
  void rejectsPasswordMismatch() {
    assertEquals(AuthInputValidator.RegistrationError.PASSWORD_MISMATCH,
        validate("suitable-password", "different-password", true));
  }

  @Test
  void enforcesLengthAndUnsafePasswordPolicies() {
    assertEquals(AuthInputValidator.RegistrationError.PASSWORD_TOO_SHORT,
        validate("abc", "abc", true));
    assertEquals(AuthInputValidator.RegistrationError.PASSWORD_TOO_LONG,
        validate("this-password-is-far-too-long", "this-password-is-far-too-long", true));
    assertEquals(AuthInputValidator.RegistrationError.PASSWORD_UNSAFE,
        validate("password", "password", true));
  }

  private static AuthInputValidator.RegistrationError validate(
      String password, String confirmation, boolean requireConfirmation) {
    return AuthInputValidator.validateRegistration(
        password, confirmation, requireConfirmation, 4, 20, true, Set.of("password"));
  }
}
