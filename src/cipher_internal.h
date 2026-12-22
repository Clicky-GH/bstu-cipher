#ifndef BSTU_CIPHER_INTERNAL_H
#define BSTU_CIPHER_INTERNAL_H

#include "cipher.h"

enum {
  FEISTEL_WORD_BYTES = 2,
  FEISTEL_BLOCK_BYTES = 2 * FEISTEL_WORD_BYTES,
  FEISTEL_KEY_WORDS = 4,
  FEISTEL_ROUNDS = 2 * FEISTEL_KEY_WORDS,
  FEISTEL_KEY_DIGITS = 2 * FEISTEL_WORD_BYTES * FEISTEL_KEY_WORDS
};

/* План хранит длину результата и рабочие данные Фейстеля */
typedef struct {
  size_t result_length;
  uint16_t round_keys[FEISTEL_ROUNDS];
  uint8_t last_plain_block[FEISTEL_BLOCK_BYTES];
} CipherPlan;

int cipher_letter_index(CipherAlphabet alphabet, uint8_t letter_byte);
int cipher_hex_digit_value(uint8_t digit);
uint8_t cipher_decode_hex_byte(const uint8_t digits[2]);

void cipher_apply_vigenere(const CipherRequest *request, uint8_t *result);

CipherStatus cipher_plan_feistel(const CipherRequest *request, CipherPlan *plan);
void cipher_process_feistel_blocks(const CipherRequest *request, const CipherPlan *plan,
                                   uint8_t *result);

#endif
