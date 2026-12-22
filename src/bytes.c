#include "cipher_internal.h"

int cipher_hex_digit_value(uint8_t digit) {
  if (digit >= '0' && digit <= '9')
    return digit - '0';
  if (digit >= 'A' && digit <= 'F')
    return digit - 'A' + 10;
  if (digit >= 'a' && digit <= 'f')
    return digit - 'a' + 10;
  return -1;
}

uint8_t cipher_decode_hex_byte(const uint8_t digits[2]) {
  /* Две цифры HEX задают старшие и младшие четыре бита */
  int high_digit = cipher_hex_digit_value(digits[0]);
  int low_digit = cipher_hex_digit_value(digits[1]);
  return (uint8_t)(16 * high_digit + low_digit);
}
