#include "cipher.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <wctype.h>

enum {
  MAX_TEXT_CHARS = 1024,
  MAX_TEXT_BYTES = MAX_TEXT_CHARS * 4,
  MAX_CIPHER_BYTES = MAX_TEXT_BYTES + 4,
  HEX_LINE_CAPACITY = MAX_CIPHER_BYTES * 3 + 1,
  RUSSIAN_CODE_PAGE = 1251
};

enum { CLI_READ_STOPPED = -1, CLI_INVALID_TEXT = -2, CLI_INVALID_HEX = -3 };

// Дочитывает длинные строки до конца перед следующим запросом
static bool read_console_line(const wchar_t *prompt, wchar_t *line,
                              size_t line_capacity) {
  for (;;) {
    fputws(prompt, stdout);
    fflush(stdout);

    size_t line_length = 0;
    bool too_long = false;
    wint_t character = fgetwc(stdin);
    /* Продолжаем читать до конца строки даже при полном буфере */
    while (character != WEOF && character != L'\n') {
      if (line_length + 1 < line_capacity) {
        line[line_length] = (wchar_t)character;
        ++line_length;
      } else {
        too_long = true;
      }
      character = fgetwc(stdin);
    }

    if (ferror(stdin) || (character == WEOF && line_length == 0)) {
      return false;
    }
    if (!too_long) {
      if (line_length > 0 && line[line_length - 1] == L'\r') {
        --line_length;
      }
      line[line_length] = L'\0';
      return true;
    }
    fputws(L"Строка слишком длинная. Повторите ввод.\n", stdout);
  }
}

// Проверяет число вместе со знаком и границами допустимого диапазона
static bool read_integer_in_range(const wchar_t *prompt, int64_t minimum, int64_t maximum,
                                  int64_t *result) {
  wchar_t line[64];
  while (read_console_line(prompt, line, sizeof(line) / sizeof(line[0]))) {
    wchar_t *number_end;
    errno = 0;
    long long parsed_number = wcstoll(line, &number_end, 10);
    if (number_end != line && errno != ERANGE) {
      while (iswspace((wint_t)*number_end)) {
        ++number_end;
      }
      if (*number_end == L'\0' && parsed_number >= minimum && parsed_number <= maximum) {
        *result = (int64_t)parsed_number;
        return true;
      }
    }
    fputws(L"Введите целое число из допустимого диапазона.\n", stdout);
  }
  return false;
}

static UINT code_page_for_alphabet(CipherAlphabet alphabet) {
  return alphabet == CIPHER_ALPHABET_RUSSIAN ? RUSSIAN_CODE_PAGE : CP_UTF8;
}

// Кодирует текст с проверкой сохранности символов
static int encode_message_text(const wchar_t *text, UINT code_page, CipherBuffer output,
                               size_t *byte_count) {
  BOOL used_default_char = FALSE;
  bool use_utf8 = code_page == CP_UTF8;
  DWORD conversion_flags = use_utf8 ? WC_ERR_INVALID_CHARS : WC_NO_BEST_FIT_CHARS;
  int encoded_count = WideCharToMultiByte(code_page, conversion_flags, text, -1,
                                          (char *)output.data, (int)output.capacity, NULL,
                                          use_utf8 ? NULL : &used_default_char);
  if (encoded_count == 0 || used_default_char)
    return CLI_INVALID_TEXT;

  *byte_count = (size_t)encoded_count - 1; /* Завершающий ноль вне данных */
  return CIPHER_OK;
}

static int hex_digit_from_wide_char(wchar_t character) {
  if (character >= L'0' && character <= L'9') {
    return character - L'0';
  }
  wint_t uppercase = towupper((wint_t)character);
  return uppercase >= L'A' && uppercase <= L'F' ? (int)(uppercase - L'A') + 10 : -1;
}

// Собирает байты из последовательности HEX без учёта пробелов
static bool decode_ciphertext_hex(const wchar_t *text, CipherBuffer output,
                                  size_t *decoded_length) {
  size_t byte_count = 0;
  int high_digit = -1;
  for (; *text != L'\0'; ++text) {
    if (iswspace((wint_t)*text))
      continue;

    int digit_value = hex_digit_from_wide_char(*text);
    if (digit_value < 0)
      return false;

    /* Записываем байт после чтения второй цифры пары */
    if (high_digit < 0) {
      high_digit = digit_value;
    } else {
      if (byte_count == output.capacity)
        return false;
      output.data[byte_count++] = (uint8_t)(high_digit * 16 + digit_value);
      high_digit = -1;
    }
  }
  if (high_digit >= 0) {
    return false;
  }
  *decoded_length = byte_count;
  return true;
}

static void print_bytes_as_hex(const uint8_t *bytes, size_t length) {
  for (size_t byte_index = 0; byte_index < length; ++byte_index) {
    wprintf(L"%02X", (unsigned int)bytes[byte_index]);
  }
  fputwc(L'\n', stdout);
}

// Показывает читаемый текст или его байты в формате HEX
static void print_plaintext(const uint8_t *bytes, size_t length, UINT code_page) {
  wchar_t text[MAX_CIPHER_BYTES + 1];
  if (length == 0) {
    fputws(L"Исходный текст пуст.\n", stdout);
    return;
  }

  int character_count =
      MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, (const char *)bytes,
                          (int)length, text, MAX_CIPHER_BYTES);
  bool can_print_text = character_count > 0;
  for (size_t character_index = 0;
       can_print_text && character_index < (size_t)character_count; ++character_index) {
    if (iswcntrl((wint_t)text[character_index]) && text[character_index] != L'\t') {
      can_print_text = false;
    }
  }
  if (can_print_text) {
    text[character_count] = L'\0';
    wprintf(L"Исходный текст: %ls\n", text);
  } else {
    fputws(L"Расшифрованные байты (HEX): ", stdout);
    print_bytes_as_hex(bytes, length);
  }
}

static int read_cipher_key(CipherOptions *options, CipherBuffer key_buffer) {
  const wchar_t *prompt = options->algorithm == CIPHER_FEISTEL
      ? L"Ключ (16 HEX-цифр без пробелов): "
      : L"Ключевое слово (без пробелов): ";
  wchar_t line[MAX_TEXT_CHARS + 1];
  size_t key_length;
  if (!read_console_line(prompt, line, MAX_TEXT_CHARS + 1))
    return CLI_READ_STOPPED;

  int status = encode_message_text(line, code_page_for_alphabet(options->alphabet),
                                   key_buffer, &key_length);
  if (status == CIPHER_OK)
    options->key = (CipherBytes){key_buffer.data, key_length};
  return status;
}

static int read_operation_input(CipherOperation operation, UINT code_page,
                                CipherBuffer input_buffer, size_t *input_length) {
  if (operation == CIPHER_ENCRYPT) {
    wchar_t text[MAX_TEXT_CHARS + 1];
    if (!read_console_line(L"Текст (одна строка): ", text, MAX_TEXT_CHARS + 1))
      return CLI_READ_STOPPED;
    return encode_message_text(text, code_page, input_buffer, input_length);
  }

  wchar_t hex_line[HEX_LINE_CAPACITY];
  if (!read_console_line(L"Шифртекст (HEX): ", hex_line, HEX_LINE_CAPACITY))
    return CLI_READ_STOPPED;
  return decode_ciphertext_hex(hex_line, input_buffer, input_length) ? CIPHER_OK
                                                                     : CLI_INVALID_HEX;
}

static int run_selected_cipher(CipherAlgorithm algorithm) {
  int64_t operation_choice;
  if (!read_integer_in_range(L"1 — зашифровать, 2 — расшифровать: ", 1, 2,
                             &operation_choice)) {
    return CLI_READ_STOPPED;
  }
  CipherOperation operation = (CipherOperation)operation_choice;
  CipherOptions options = {0};
  options.algorithm = algorithm;
  if (algorithm != CIPHER_FEISTEL) {
    int64_t alphabet_choice;
    if (!read_integer_in_range(L"1 — русский алфавит, 2 — латинский: ", 1, 2,
                               &alphabet_choice)) {
      return CLI_READ_STOPPED;
    }
    options.alphabet = (CipherAlphabet)alphabet_choice;
  }

  uint8_t key_bytes[MAX_TEXT_BYTES + 1];
  CipherBuffer key_buffer = {key_bytes, sizeof(key_bytes)};
  int status = read_cipher_key(&options, key_buffer);
  if (status != CIPHER_OK)
    return status;

  /* Получаем байты из шифртекста в формате HEX или из открытого текста */
  uint8_t input_bytes[MAX_CIPHER_BYTES];
  size_t input_length;
  UINT code_page = code_page_for_alphabet(options.alphabet);
  CipherBuffer input_buffer = {input_bytes, sizeof(input_bytes)};
  status = read_operation_input(operation, code_page, input_buffer, &input_length);
  if (status != CIPHER_OK)
    return status;

  uint8_t result_bytes[MAX_CIPHER_BYTES];
  /* Объединяем параметры операции и входные байты в одном запросе */
  CipherRequest request = {&options, operation, {input_bytes, input_length}};
  CipherBuffer output = {result_bytes, sizeof(result_bytes)};
  size_t result_length;
  status = cipher_transform(&request, output, &result_length);
  if (status != CIPHER_OK)
    return status;

  if (operation == CIPHER_DECRYPT) {
    print_plaintext(result_bytes, result_length, code_page);
  } else if (result_length == 0) {
    fputws(L"Шифртекст пуст.\n", stdout);
  } else {
    fputws(L"Шифртекст (HEX): ", stdout);
    print_bytes_as_hex(result_bytes, result_length);
  }
  return CIPHER_OK;
}

int main(void) {
  // Кодировка ввода из терминала UTF-16 и из файла или канала UTF-8
  int stdin_descriptor = _fileno(stdin);
  _setmode(stdin_descriptor, _isatty(stdin_descriptor) ? _O_U16TEXT : _O_U8TEXT);
  _setmode(_fileno(stdout), _O_U8TEXT);

  const CipherAlgorithm algorithms[] = {
      CIPHER_VIGENERE, CIPHER_VIGENERE_CHAINED, CIPHER_FEISTEL
  };
  int64_t algorithm_choice;
  bool exit_requested = false;
  fputws(L"Библиотека учебных шифров\n", stdout);
  while (!exit_requested) {
    fputws(L"\n1 — Шифр Виженера\n"
           L"2 — Шифр Виженера со сцеплением\n"
           L"3 — Авторский шифр на сети Фейстеля\n"
           L"0 — Выход\n",
           stdout);
    exit_requested =
        !read_integer_in_range(L"Выберите шифр: ", 0,
            (int64_t)(sizeof(algorithms) / sizeof(algorithms[0])),
            &algorithm_choice) ||
        algorithm_choice == 0;
    if (!exit_requested) {
      switch (run_selected_cipher(algorithms[algorithm_choice - 1])) {
      case CIPHER_OK:
      case CLI_READ_STOPPED:
        break;
      case CLI_INVALID_TEXT:
        fputws(L"Строку нельзя представить в кодировке выбранного режима.\n", stdout);
        break;
      case CLI_INVALID_HEX:
        fputws(L"Ошибка: введите пары HEX-цифр от 0 до 9 и от A до F.\n", stdout);
        break;
      case CIPHER_INVALID_KEY:
        fputws(L"Ошибка: Неверный ключ для выбранного шифра.\n", stdout);
        break;
      case CIPHER_INVALID_CIPHERTEXT:
        fputws(L"Ошибка: Неверная длина или дополнение шифртекста. "
               L"Проверьте данные и ключ.\n",
               stdout);
        break;
      default:
        fputws(L"Ошибка: Не удалось выполнить преобразование. "
               L"Проверьте параметры.\n",
               stdout);
        break;
      }
    }
  }
  return ferror(stdin) || ferror(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
}
