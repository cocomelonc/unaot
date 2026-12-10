/* reader.h - bounds-checked little-endian byte reader.
 * every access is validated; unaot treats each .aot as hostile input (WAMR's
 * own loader has had memory-safety CVEs, e.g. CVE-2024-34251 in the aot path). */
#ifndef UNAOT_READER_H
#define UNAOT_READER_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
  const uint8_t *base;
  size_t         len;
  size_t         pos;
  int            err;
} reader_t;

static inline void rd_init(reader_t *r, const uint8_t *base, size_t len) {
  r->base = base; r->len = len; r->pos = 0; r->err = 0;
}
static inline int rd_in_bounds(const reader_t *r, size_t off, size_t n) {
  return off <= r->len && n <= r->len - off;
}
static inline uint8_t rd_u8_at(reader_t *r, size_t off) {
  if (!rd_in_bounds(r, off, 1)) { r->err = 1; return 0; }
  return r->base[off];
}
static inline uint16_t rd_u16_at(reader_t *r, size_t off) {
  if (!rd_in_bounds(r, off, 2)) { r->err = 1; return 0; }
  return (uint16_t)(r->base[off] | (r->base[off + 1] << 8));
}
static inline uint32_t rd_u32_at(reader_t *r, size_t off) {
  if (!rd_in_bounds(r, off, 4)) { r->err = 1; return 0; }
  return (uint32_t)(r->base[off] | ((uint32_t)r->base[off+1] << 8)
                    | ((uint32_t)r->base[off+2] << 16) | ((uint32_t)r->base[off+3] << 24));
}
static inline uint64_t rd_u64_at(reader_t *r, size_t off) {
  if (!rd_in_bounds(r, off, 8)) { r->err = 1; return 0; }
  return (uint64_t)rd_u32_at(r, off) | ((uint64_t)rd_u32_at(r, off + 4) << 32);
}

#endif /* UNAOT_READER_H */
