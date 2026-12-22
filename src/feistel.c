#include "cipher_internal.h"

#include <stdbool.h>
#include <string.h>

static uint16_t read_big_endian_word(const uint8_t bytes[FEISTEL_WORD_BYTES]) {
  return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static void write_big_endian_word(uint16_t word, uint8_t bytes[FEISTEL_WORD_BYTES]) {
  bytes[0] = (uint8_t)(word >> 8);
  bytes[1] = (uint8_t)word;
}

static void build_round_keys(CipherOperation operation, CipherBytes hex_key,
                             uint16_t round_keys[FEISTEL_ROUNDS]) {
  /* Из каждых четырёх цифр HEX получаем один подключ */
  for (size_t word_index = 0; word_index < FEISTEL_KEY_WORDS; ++word_index) {
    const uint8_t *word_digits = hex_key.data + word_index * 4;
    uint8_t word_bytes[] = {cipher_decode_hex_byte(word_digits),
                            cipher_decode_hex_byte(word_digits + 2)};
    uint16_t key_word = read_big_endian_word(word_bytes);
    /* Укладываем четыре подключа дважды в порядке выбранной операции */
    size_t round_index =
        operation == CIPHER_ENCRYPT ? word_index : FEISTEL_KEY_WORDS - 1 - word_index;
    round_keys[round_index] = key_word;
    round_keys[round_index + FEISTEL_KEY_WORDS] = key_word;
  }
}

static uint16_t feistel_round_value(uint16_t right_half, uint16_t round_key) {
  /* Оставляем младшие 16 бит суммы и выполняем циклический сдвиг */
  uint16_t wrapped_sum = (uint16_t)((uint32_t)right_half + round_key);
  return (uint16_t)(((uint32_t)wrapped_sum << 3) | (wrapped_sum >> 13));
}

static void transform_feistel_block(CipherOperation operation,
                                    const uint16_t round_keys[FEISTEL_ROUNDS],
                                    const uint8_t input_block[FEISTEL_BLOCK_BYTES],
                                    uint8_t result_block[FEISTEL_BLOCK_BYTES]) {
  /* Обмен половин до и после раундов даёт обратное преобразование */
  size_t left_offset = operation == CIPHER_ENCRYPT ? 0 : FEISTEL_WORD_BYTES;
  size_t right_offset = FEISTEL_WORD_BYTES - left_offset;
  uint16_t left_half = read_big_endian_word(input_block + left_offset);
  uint16_t right_half = read_big_endian_word(input_block + right_offset);

  /* Правая половина переходит влево и результат XOR записывается вправо */
  for (size_t round_index = 0; round_index < FEISTEL_ROUNDS; ++round_index) {
    uint16_t round_key = round_keys[round_index];
    uint16_t round_value = feistel_round_value(right_half, round_key);
    uint16_t next_right_half = (uint16_t)(left_half ^ round_value);
    left_half = right_half;
    right_half = next_right_half;
  }

  write_big_endian_word(left_half, result_block + left_offset);
  write_big_endian_word(right_half, result_block + right_offset);
}

CipherStatus cipher_plan_feistel(const CipherRequest *request, CipherPlan *plan) {
  CipherBytes input = request->input;
  size_t partial_block_length = input.length % FEISTEL_BLOCK_BYTES;
  build_round_keys(request->operation, request->options->key, plan->round_keys);

  if (request->operation == CIPHER_ENCRYPT) {
    /* Сообщение из полных блоков требует целого блока дополнения */
    size_t padding_length = FEISTEL_BLOCK_BYTES - partial_block_length;
    if (input.length > SIZE_MAX - padding_length)
      return CIPHER_INVALID_ARGUMENT;
    plan->result_length = input.length + padding_length;
    return CIPHER_OK;
  }

  if (input.length == 0 || partial_block_length != 0)
    return CIPHER_INVALID_CIPHERTEXT;

  /* Сохраняем последний расшифрованный блок для дальнейшей записи */
  size_t last_block_offset = input.length - FEISTEL_BLOCK_BYTES;
  transform_feistel_block(CIPHER_DECRYPT, plan->round_keys,
                          input.data + last_block_offset, plan->last_plain_block);

  /* Последний байт задаёт длину дополнения и значение всех его байтов */
  size_t padding_length = plan->last_plain_block[FEISTEL_BLOCK_BYTES - 1];
  if (padding_length == 0 || padding_length > FEISTEL_BLOCK_BYTES)
    return CIPHER_INVALID_CIPHERTEXT;
  for (size_t byte_index = FEISTEL_BLOCK_BYTES - padding_length;
       byte_index < FEISTEL_BLOCK_BYTES; ++byte_index) {
    if (plan->last_plain_block[byte_index] != padding_length)
      return CIPHER_INVALID_CIPHERTEXT;
  }

  plan->result_length = input.length - padding_length;
  return CIPHER_OK;
}

void cipher_process_feistel_blocks(const CipherRequest *request, const CipherPlan *plan,
                                   uint8_t *result) {
  CipherBytes input = request->input;
  bool encrypting = request->operation == CIPHER_ENCRYPT;
  size_t cipher_length = encrypting ? plan->result_length : input.length;
  size_t last_block_offset = cipher_length - FEISTEL_BLOCK_BYTES;

  /* Сначала преобразуем полные блоки перед последним */
  for (size_t block_offset = 0; block_offset < last_block_offset;
       block_offset += FEISTEL_BLOCK_BYTES) {
    transform_feistel_block(request->operation, plan->round_keys,
                            input.data + block_offset, result + block_offset);
  }

  if (encrypting) {
    size_t tail_length = input.length - last_block_offset;
    size_t padding_length = FEISTEL_BLOCK_BYTES - tail_length;
    uint8_t padded_block[FEISTEL_BLOCK_BYTES];

    if (tail_length != 0)
      memcpy(padded_block, input.data + last_block_offset, tail_length);
    /* Свободные позиции последнего блока заполняем длиной дополнения */
    memset(padded_block + tail_length, (int)padding_length, padding_length);
    transform_feistel_block(CIPHER_ENCRYPT, plan->round_keys, padded_block,
                            result + last_block_offset);
  } else {
    /* Копируем из проверенного блока только байты исходного текста */
    size_t tail_length = plan->result_length - last_block_offset;
    if (tail_length != 0)
      memcpy(result + last_block_offset, plan->last_plain_block, tail_length);
  }
}
