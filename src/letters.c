#include "cipher_internal.h"

#include <stdbool.h>

enum { YO_INDEX = 6, UPPER_YO = 0xA8, LOWER_YO = 0xB8, UPPER_A = 0xC0, LOWER_A = 0xE0 };

static int cipher_alphabet_length(CipherAlphabet alphabet) {
  return alphabet == CIPHER_ALPHABET_RUSSIAN ? 33 : 26;
}

int cipher_letter_index(CipherAlphabet alphabet, uint8_t letter_byte) {
  if (alphabet == CIPHER_ALPHABET_LATIN) {
    if (letter_byte >= 'A' && letter_byte <= 'Z')
      return letter_byte - 'A';
    if (letter_byte >= 'a' && letter_byte <= 'z')
      return letter_byte - 'a';
    return -1;
  }

  /* В Windows-1251 буквы Ё и ё находятся вне диапазонов от А до Я и от а до я */
  if (letter_byte == UPPER_YO || letter_byte == LOWER_YO)
    return YO_INDEX;
  if (letter_byte < UPPER_A)
    return -1;

  int letter_index = letter_byte - (letter_byte >= LOWER_A ? LOWER_A : UPPER_A);
  return letter_index < YO_INDEX ? letter_index : letter_index + 1;
}

static uint8_t letter_from_index(CipherAlphabet alphabet, int letter_index,
                                 bool uppercase) {
  if (alphabet == CIPHER_ALPHABET_LATIN)
    return (uint8_t)((uppercase ? 'A' : 'a') + letter_index);
  if (letter_index == YO_INDEX)
    return uppercase ? UPPER_YO : LOWER_YO;

  int first_letter_byte = uppercase ? UPPER_A : LOWER_A;
  return (uint8_t)(first_letter_byte + letter_index - (letter_index > YO_INDEX));
}

/* Индекс отклоняется от диапазона не более чем на одну длину алфавита */
static int wrap_letter_index(int shifted_index, int alphabet_length) {
  if (shifted_index < 0)
    return shifted_index + alphabet_length;
  if (shifted_index >= alphabet_length)
    return shifted_index - alphabet_length;
  return shifted_index;
}

void cipher_apply_vigenere(const CipherRequest *request, uint8_t *result) {
  CipherBytes input = request->input;
  CipherBytes keyword = request->options->key;
  CipherAlphabet alphabet = request->options->alphabet;
  int alphabet_length = cipher_alphabet_length(alphabet);
  bool use_chaining = request->options->algorithm == CIPHER_VIGENERE_CHAINED;
  bool decrypting = request->operation == CIPHER_DECRYPT;
  /* Первую букву обрабатываем без сдвига от предыдущей */
  int previous_cipher_index = 0;
  size_t key_index = 0;

  for (size_t byte_index = 0; byte_index < input.length; ++byte_index) {
    uint8_t letter_byte = input.data[byte_index];
    int letter_index = cipher_letter_index(alphabet, letter_byte);
    if (letter_index >= 0) {
      bool uppercase = letter_byte == letter_from_index(alphabet, letter_index, true);
      /* К сдвигу от ключа добавляем номер предыдущей шифрованной буквы */
      int key_shift = cipher_letter_index(alphabet, keyword.data[key_index]);
      int shift = wrap_letter_index(key_shift + previous_cipher_index, alphabet_length);
      int shifted_index = letter_index + (decrypting ? -shift : shift);
      int result_index = wrap_letter_index(shifted_index, alphabet_length);

      /* При расшифровании шифрованная буква берётся со входа */
      if (use_chaining)
        previous_cipher_index = decrypting ? letter_index : result_index;
      letter_byte = letter_from_index(alphabet, result_index, uppercase);
      /* Позиция ключа меняется только при обработке буквы */
      if (++key_index == keyword.length)
        key_index = 0;
    }
    result[byte_index] = letter_byte;
  }
}
