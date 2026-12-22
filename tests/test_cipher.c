#include "cipher.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

#define BYTES(array) ((CipherBytes){(array), sizeof(array)})

static size_t failed_check_count;

// Записывает результат неудачной проверки
static void check_condition(bool condition, const char *test_name) {
  if (!condition) {
    fprintf(stderr, "Проверка не пройдена: %s\n", test_name);
    ++failed_check_count;
  }
}

static void check_direction(const char *test_name, const CipherOptions *options,
                            CipherOperation operation, CipherBytes input,
                            CipherBytes expected) {
  uint8_t result[256];
  CipherBuffer output = {result, expected.length};
  size_t required_size = SIZE_MAX;
  size_t result_length = SIZE_MAX;
  CipherRequest request = {options, operation, input};

  /* Расчёт размера и преобразование должны дать одну длину */
  CipherStatus status = cipher_get_result_size(&request, &required_size);
  check_condition(status == CIPHER_OK && required_size == expected.length, test_name);

  status = cipher_transform(&request, output, &result_length);
  check_condition(
      status == CIPHER_OK && result_length == expected.length &&
          (result_length == 0 || memcmp(result, expected.data, result_length) == 0),
      test_name);
}

static void check_vector(const char *test_name, const CipherOptions *options,
                         CipherBytes plain, CipherBytes encrypted) {
  check_direction(test_name, options, CIPHER_ENCRYPT, plain, encrypted);
  check_direction(test_name, options, CIPHER_DECRYPT, encrypted, plain);
}

// Проверяет восстановление всех исходных байтов
static void check_round_trip(const CipherOptions *options, CipherBytes input) {
  uint8_t ciphertext[260];
  uint8_t restored[256];
  size_t cipher_length = 0;
  size_t restored_length = 0;
  CipherBuffer cipher_buffer = {ciphertext, sizeof(ciphertext)};
  CipherBuffer plain_buffer = {restored, sizeof(restored)};
  CipherRequest encrypt_request = {options, CIPHER_ENCRYPT, input};

  CipherStatus status = cipher_transform(&encrypt_request, cipher_buffer, &cipher_length);
  check_condition(status == CIPHER_OK, "зашифрование перед обратной проверкой");
  if (status == CIPHER_OK) {
    CipherRequest decrypt_request = {
        options, CIPHER_DECRYPT, {ciphertext, cipher_length}};
    status = cipher_transform(&decrypt_request, plain_buffer, &restored_length);
    check_condition(status == CIPHER_OK && restored_length == input.length,
                    "длина после расшифрования");
    if (status == CIPHER_OK && restored_length == input.length) {
      check_condition(restored_length == 0 ||
                          memcmp(input.data, restored, restored_length) == 0,
                      "восстановление исходных байтов");
    }
  }
}

// Проверяет код ошибки и сохранность результата
static void check_error(const char *test_name, const CipherOptions *options,
                        CipherOperation operation, CipherBytes input, size_t capacity,
                        CipherStatus expected) {
  uint8_t saved[] = {0xAB, 0xCD, 0xEF, 0x12, 0x34};
  uint8_t result[sizeof(saved)];
  CipherBuffer output = {result, capacity};
  size_t result_length = 99;
  /* Заполняем буфер байтами для проверки */
  memcpy(result, saved, sizeof(saved));

  CipherRequest request = {options, operation, input};
  CipherStatus status = cipher_transform(&request, output, &result_length);
  check_condition(status == expected, test_name);
  check_condition(result_length == 99 && memcmp(result, saved, sizeof(saved)) == 0,
                  "при ошибке буфер и длина сохраняются");

  /* При расчёте размера выходной буфер не используется */
  if (expected != CIPHER_BUFFER_TOO_SMALL) {
    status = cipher_get_result_size(&request, &result_length);
    check_condition(status == expected && result_length == 99,
                    "ошибка при расчёте длины результата");
  }
}

static const uint8_t vigenere_key[] = {0xE1, 0xC2};
static const uint8_t feistel_key[] = "0001000200030004";

static const CipherOptions vigenere = {CIPHER_VIGENERE,
                                       CIPHER_ALPHABET_RUSSIAN,
                                       {vigenere_key, sizeof(vigenere_key)}};
static const CipherOptions chained = {CIPHER_VIGENERE_CHAINED,
                                      CIPHER_ALPHABET_RUSSIAN,
                                      {vigenere_key, sizeof(vigenere_key)}};
static const CipherOptions feistel = {CIPHER_FEISTEL,
                                      CIPHER_ALPHABET_NONE,
                                      {feistel_key, sizeof(feistel_key) - 1}};

// Проверяет каждый шифр на эталонной паре
static void check_known_ciphertexts(void) {
  /* Русские буквы записаны байтами Windows-1251 */
  const uint8_t vigenere_plain[] = {0xC0, 0xE0, ',', ' ', 0xC0, 0xC0, '!'};
  const uint8_t vigenere_cipher[] = {0xC1, 0xE2, ',', ' ', 0xC1, 0xC2, '!'};
  const uint8_t chained_plain[] = {0xC0, 0xC0, ' ', 0xC0, 0xC0};
  const uint8_t chained_cipher[] = {0xC1, 0xC3, ' ', 0xC4, 0xA8};
  const uint8_t feistel_plain[] = {0xC0};
  const uint8_t feistel_cipher[] = {0x6E, 0x89, 0x6F, 0x15};

  const struct {
    const char *test_name;
    const CipherOptions *options;
    CipherBytes plain;
    CipherBytes encrypted;
  } test_cases[] = {
      {"шифр Виженера", &vigenere, BYTES(vigenere_plain), BYTES(vigenere_cipher)},
      {"шифр Виженера со сцеплением", &chained, BYTES(chained_plain),
       BYTES(chained_cipher)},
      {"сеть Фейстеля", &feistel, BYTES(feistel_plain), BYTES(feistel_cipher)}};

  for (size_t case_index = 0; case_index < sizeof(test_cases) / sizeof(test_cases[0]);
       ++case_index) {
    check_vector(test_cases[case_index].test_name, test_cases[case_index].options,
                 test_cases[case_index].plain, test_cases[case_index].encrypted);
  }
}

// Проверяет пустые данные и граничные значения
static void check_edge_cases(void) {
  const CipherOptions *test_options[] = {&vigenere, &chained, &feistel};
  uint8_t all_bytes[256];
  for (size_t byte_index = 0; byte_index < sizeof(all_bytes); ++byte_index) {
    all_bytes[byte_index] = (uint8_t)byte_index;
  }

  for (size_t options_index = 0;
       options_index < sizeof(test_options) / sizeof(test_options[0]); ++options_index) {
    check_round_trip(test_options[options_index], BYTES(all_bytes));
    check_round_trip(test_options[options_index], (CipherBytes){all_bytes, 1});
    check_round_trip(test_options[options_index], (CipherBytes){all_bytes, 0});
  }

  /* Байт 04 уже есть в исходных данных */
  const uint8_t full_block[] = {0x00, 0xA8, 0xFF, 0x04};
  const uint8_t full_cipher[] = {0xAE, 0xB7, 0x68, 0xCD, 0x07, 0xAB, 0xA6, 0x8B};
  const uint8_t padded_empty[] = {0x07, 0xAB, 0xA6, 0x8B};
  check_vector("сеть Фейстеля: полный блок с байтом 04", &feistel, BYTES(full_block),
               BYTES(full_cipher));
  check_vector("сеть Фейстеля: пустой ввод", &feistel, (CipherBytes){NULL, 0},
               BYTES(padded_empty));

  const uint8_t changed_plain[] = {0xC1};
  const uint8_t changed_cipher[] = {0x6B, 0xB9, 0x4F, 0x15};
  check_vector("сеть Фейстеля: изменение одного бита", &feistel, BYTES(changed_plain),
               BYTES(changed_cipher));

  /* Проверяем все варианты дополнения на границе первого блока */
  for (size_t plain_length = 2; plain_length <= 7; ++plain_length) {
    check_round_trip(&feistel, (CipherBytes){all_bytes, plain_length});
  }

  size_t result_length = 99;
  CipherRequest empty_input = {&vigenere, CIPHER_ENCRYPT, {NULL, 0}};
  CipherRequest empty_result = {&feistel, CIPHER_DECRYPT, BYTES(padded_empty)};
  CipherBuffer empty_buffer = {NULL, 0};
  check_condition(cipher_transform(&empty_input, empty_buffer, &result_length) ==
                          CIPHER_OK &&
                      result_length == 0,
                  "нулевые указатели при пустом вводе и результате");
  check_condition(cipher_transform(&empty_result, empty_buffer, &result_length) ==
                          CIPHER_OK &&
                      result_length == 0,
                  "пустой результат Фейстеля без буфера");
}

// Проверяет неверные ключи и параметры
static void check_invalid_requests(void) {
  const uint8_t data[] = {0xC0};
  CipherBytes plain = {data, sizeof(data)};

  check_error("неизвестная операция", &vigenere, 0, plain, 5, CIPHER_INVALID_ARGUMENT);
  check_error("отсутствуют параметры шифра", NULL, CIPHER_ENCRYPT, plain, 5,
              CIPHER_INVALID_ARGUMENT);
  size_t result_size = 99;
  check_condition(cipher_get_result_size(NULL, &result_size) == CIPHER_INVALID_ARGUMENT &&
                      result_size == 99,
                  "отсутствует запрос на расчёт размера");
  check_condition(cipher_transform(NULL, (CipherBuffer){NULL, 0}, &result_size) ==
                          CIPHER_INVALID_ARGUMENT &&
                      result_size == 99,
                  "отсутствует запрос на преобразование");

  CipherOptions invalid_options = vigenere;
  /* Идентификаторы удалённых алгоритмов больше не принимаются */
  const CipherAlgorithm unknown_algorithms[] = {1, 3, 4, 99};
  for (size_t index = 0;
       index < sizeof(unknown_algorithms) / sizeof(unknown_algorithms[0]); ++index) {
    invalid_options.algorithm = unknown_algorithms[index];
    check_error("неизвестный алгоритм", &invalid_options, CIPHER_ENCRYPT, plain, 5,
                CIPHER_UNKNOWN_ALGORITHM);
  }

  invalid_options = vigenere;
  invalid_options.alphabet = CIPHER_ALPHABET_NONE;
  check_error("алфавит не задан", &invalid_options, CIPHER_ENCRYPT, plain, 5,
              CIPHER_INVALID_ARGUMENT);
  check_error("нулевой указатель при ненулевой длине", &vigenere, CIPHER_ENCRYPT,
              (CipherBytes){NULL, 1}, 5, CIPHER_INVALID_ARGUMENT);

  invalid_options = vigenere;
  invalid_options.key = (CipherBytes){NULL, 0};
  check_error("пустое ключевое слово", &invalid_options, CIPHER_ENCRYPT, plain, 5,
              CIPHER_INVALID_KEY);

  invalid_options = feistel;
  invalid_options.key.length = 15;
  check_error("нечётное число шестнадцатеричных цифр", &invalid_options, CIPHER_ENCRYPT,
              plain, 5, CIPHER_INVALID_KEY);

  const uint8_t bad_key[] = "000100020003000Z";
  invalid_options = feistel;
  invalid_options.key = (CipherBytes){bad_key, sizeof(bad_key) - 1};
  check_error("недопустимая цифра в ключе Фейстеля", &invalid_options, CIPHER_ENCRYPT,
              plain, 5, CIPHER_INVALID_KEY);
  check_error("слишком маленький выходной буфер", &feistel, CIPHER_ENCRYPT, plain, 3,
              CIPHER_BUFFER_TOO_SMALL);

  const uint8_t short_block[] = {0x44, 0x59, 0x1E};
  const uint8_t bad_padding[] = {0x44, 0x59, 0x1E, 0xCF};
  /* Блок с допустимой длиной дополнения и разными байтами дополнения */
  const uint8_t mismatched_padding[] = {0x85, 0x99, 0x5A, 0x9E};
  check_error("неполный блок шифртекста", &feistel, CIPHER_DECRYPT, BYTES(short_block), 5,
              CIPHER_INVALID_CIPHERTEXT);
  check_error("пустой шифртекст", &feistel, CIPHER_DECRYPT, (CipherBytes){NULL, 0}, 5,
              CIPHER_INVALID_CIPHERTEXT);
  check_error("нулевая длина дополнения", &feistel, CIPHER_DECRYPT, BYTES(bad_padding), 5,
              CIPHER_INVALID_CIPHERTEXT);
  check_error("байты дополнения не совпадают", &feistel, CIPHER_DECRYPT,
              BYTES(mismatched_padding), 5, CIPHER_INVALID_CIPHERTEXT);
}

// Запускает все проверки
int main(void) {
#ifdef _WIN32
  /* Устанавливаем кодировку русских сообщений в консоли */
  UINT original_console_code_page = GetConsoleOutputCP();
  if (original_console_code_page != 0) {
    SetConsoleOutputCP(CP_UTF8);
  }
#endif

  check_known_ciphertexts();
  check_edge_cases();
  check_invalid_requests();

  if (failed_check_count != 0) {
    fprintf(stderr, "Не пройдено проверок: %zu.\n", failed_check_count);
  } else {
    puts("Все проверки шифров пройдены.");
  }

#ifdef _WIN32
  /* Возвращаем кодировку после вывода сообщений */
  if (original_console_code_page != 0) {
    fflush(stdout);
    fflush(stderr);
    SetConsoleOutputCP(original_console_code_page);
  }
#endif
  return failed_check_count == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
