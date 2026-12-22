#include "cipher_internal.h"

#include <stdbool.h>

static bool is_valid_keyword(CipherAlphabet alphabet, CipherBytes keyword) {
  if (keyword.data == NULL || keyword.length == 0)
    return false;

  for (size_t key_index = 0; key_index < keyword.length; ++key_index) {
    if (cipher_letter_index(alphabet, keyword.data[key_index]) < 0)
      return false;
  }
  return true;
}

static bool is_valid_feistel_key(CipherBytes hex_key) {
  if (hex_key.data == NULL || hex_key.length != FEISTEL_KEY_DIGITS)
    return false;

  for (size_t digit_index = 0; digit_index < hex_key.length; ++digit_index) {
    if (cipher_hex_digit_value(hex_key.data[digit_index]) < 0)
      return false;
  }
  return true;
}

static CipherStatus validate_algorithm_options(const CipherOptions *options) {
  switch (options->algorithm) {
  /* Оба режима Виженера используют выбранный алфавит */
  case CIPHER_VIGENERE:
  case CIPHER_VIGENERE_CHAINED:
    if (options->alphabet != CIPHER_ALPHABET_RUSSIAN &&
        options->alphabet != CIPHER_ALPHABET_LATIN)
      return CIPHER_INVALID_ARGUMENT;
    if (!is_valid_keyword(options->alphabet, options->key))
      return CIPHER_INVALID_KEY;
    return CIPHER_OK;

  /* Для Фейстеля проверяем ключ в формате HEX */
  case CIPHER_FEISTEL:
    if (options->alphabet != CIPHER_ALPHABET_NONE)
      return CIPHER_INVALID_ARGUMENT;
    return is_valid_feistel_key(options->key) ? CIPHER_OK : CIPHER_INVALID_KEY;

  default:
    return CIPHER_UNKNOWN_ALGORITHM;
  }
}

static CipherStatus plan_cipher_operation(const CipherRequest *request,
                                          CipherPlan *plan) {
  /* Проверяем запрос до чтения настроек и входных байтов */
  if (request == NULL || request->options == NULL ||
      (request->input.data == NULL && request->input.length != 0) ||
      (request->operation != CIPHER_ENCRYPT && request->operation != CIPHER_DECRYPT))
    return CIPHER_INVALID_ARGUMENT;

  CipherStatus status = validate_algorithm_options(request->options);
  if (status != CIPHER_OK)
    return status;

  if (request->options->algorithm == CIPHER_FEISTEL)
    return cipher_plan_feistel(request, plan);

  /* В обоих режимах Виженера длина сообщения сохраняется */
  plan->result_length = request->input.length;
  return CIPHER_OK;
}

CipherStatus cipher_get_result_size(const CipherRequest *request, size_t *result_size) {
  if (result_size == NULL)
    return CIPHER_INVALID_ARGUMENT;

  CipherPlan plan;
  CipherStatus status = plan_cipher_operation(request, &plan);
  if (status == CIPHER_OK)
    *result_size = plan.result_length;
  return status;
}

CipherStatus cipher_transform(const CipherRequest *request, CipherBuffer output,
                              size_t *bytes_written) {
  if (bytes_written == NULL || (output.data == NULL && output.capacity != 0))
    return CIPHER_INVALID_ARGUMENT;

  CipherPlan plan;
  CipherStatus status = plan_cipher_operation(request, &plan);
  if (status != CIPHER_OK)
    return status;
  /* Проверяем ёмкость до первой записи */
  if (output.capacity < plan.result_length)
    return CIPHER_BUFFER_TOO_SMALL;

  /* Пустой результат не требует записи в буфер */
  if (plan.result_length != 0) {
    if (request->options->algorithm == CIPHER_FEISTEL)
      cipher_process_feistel_blocks(request, &plan, output.data);
    else
      cipher_apply_vigenere(request, output.data);
  }
  *bytes_written = plan.result_length;
  return CIPHER_OK;
}
