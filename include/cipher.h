#ifndef BSTU_CIPHER_H
#define BSTU_CIPHER_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(CIPHER_BUILD_DLL)
#define CIPHER_API __declspec(dllexport)
#elif defined(_WIN32) && defined(CIPHER_USE_DLL)
#define CIPHER_API __declspec(dllimport)
#else
#define CIPHER_API
#endif

typedef uint32_t CipherAlgorithm;
enum {
  CIPHER_VIGENERE = 2,
  CIPHER_VIGENERE_CHAINED = 5,
  CIPHER_FEISTEL = 6
};

typedef uint32_t CipherAlphabet;
enum {
  CIPHER_ALPHABET_NONE = 0,
  CIPHER_ALPHABET_RUSSIAN = 1, /* В Windows-1251 ставим Ё после Е */
  CIPHER_ALPHABET_LATIN = 2
};

typedef uint32_t CipherOperation;
enum { CIPHER_ENCRYPT = 1, CIPHER_DECRYPT = 2 };

typedef int32_t CipherStatus;
enum {
  CIPHER_OK = 0,
  CIPHER_UNKNOWN_ALGORITHM = 1,
  CIPHER_INVALID_ARGUMENT = 2,
  CIPHER_INVALID_KEY = 3,
  CIPHER_INVALID_CIPHERTEXT = 4,
  CIPHER_BUFFER_TOO_SMALL = 5
};

typedef struct CipherBytes {
  const uint8_t *data;
  size_t length;
} CipherBytes;

typedef struct CipherBuffer {
  uint8_t *data;
  size_t capacity;
} CipherBuffer;

/**
 * Оба режима Виженера принимают непустое слово выбранного алфавита
 * Для Фейстеля нужны ровно 16 цифр HEX
 */
typedef struct CipherOptions {
  CipherAlgorithm algorithm;
  CipherAlphabet alphabet; /* CIPHER_ALPHABET_NONE для Фейстеля */
  CipherBytes key;
} CipherOptions;

typedef struct CipherRequest {
  const CipherOptions *options;
  CipherOperation operation;
  CipherBytes input;
} CipherRequest;

/**
 * Длина и ёмкость измеряются в байтах
 * При нулевой длине или ёмкости указатель на байты может быть NULL
 * Вызывающая программа выделяет раздельные области для буфера и длины
 * Обе области размещаются отдельно от запроса и всех его данных
 * При ошибке содержимое буфера и значение длины сохраняются
 */

/** Вычисляет точный размер результата с проверкой дополнения Фейстеля */
CIPHER_API CipherStatus cipher_get_result_size(const CipherRequest *request,
                                               size_t *result_size);

/** Выполняет указанную в запросе операцию и записывает длину результата */
CIPHER_API CipherStatus cipher_transform(const CipherRequest *request,
                                         CipherBuffer output, size_t *bytes_written);

#endif
