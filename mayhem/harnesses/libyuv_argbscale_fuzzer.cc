// libyuv_argbscale_fuzzer.cc — libFuzzer harness for libyuv's public ARGBScale() packed-ARGB
// scaler (source/scale_argb.cc, scale_common.cc, scale_any.cc, row_*.cc).
//
// Input layout (all little-endian):
//   [0]  u16 src_width   (1..32768, ARGBScale's own accepted range)
//   [2]  u16 src_height  (1..32768, ARGBScale's own accepted range)
//   [4]  u16 dst_width   (1..kMaxDstDim)
//   [6]  u16 dst_height  (1..kMaxDstDim)
//   [8]  u8  filter mode selector (mod 4 -> FilterMode enum)
//   [9]  u8  flags: bit0 = negative src_height (ARGBScale's documented "invert" form)
//   [10..] pixel bytes, tiled over the src_width*src_height*4 source frame
//
// ARGBScale's contract (include/libyuv/scale_argb.h, scale_argb.cc) accepts source frames up to
// 32768 rows; a frame that tall would take a 128 KiB+ input to spell out byte for byte, so the
// pixel payload is repeated to fill the frame — the pixel values never change the scaler's control
// flow, only the dimensions do. The memory caps below only bound the harness's own allocations.
// Each input is independent: no state survives an iteration.
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "libyuv/scale_argb.h"

namespace {
constexpr int kMaxSrcDim = 32768;           // ARGBScale rejects |src_width|/|src_height| > 32768
constexpr int kMaxDstDim = 4096;
constexpr size_t kMaxSrcBytes = 64u << 20;  // harness allocation bound
constexpr size_t kMaxDstBytes = 16u << 20;

uint16_t ReadU16LE(const uint8_t* p) {
  return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 10) return -1;

  int src_w = ReadU16LE(data);
  int src_h = ReadU16LE(data + 2);
  int dst_w = ReadU16LE(data + 4);
  int dst_h = ReadU16LE(data + 6);
  if (src_w < 1 || src_h < 1 || src_w > kMaxSrcDim || src_h > kMaxSrcDim) return -1;
  if (dst_w < 1 || dst_h < 1 || dst_w > kMaxDstDim || dst_h > kMaxDstDim) return -1;

  static const libyuv::FilterMode kFilters[4] = {
      libyuv::kFilterNone, libyuv::kFilterLinear, libyuv::kFilterBilinear, libyuv::kFilterBox};
  libyuv::FilterMode filter = kFilters[data[8] % 4];
  bool invert = (data[9] & 1) != 0;

  size_t src_stride = static_cast<size_t>(src_w) * 4;
  size_t src_bytes = src_stride * static_cast<size_t>(src_h);
  size_t dst_stride = static_cast<size_t>(dst_w) * 4;
  size_t dst_bytes = dst_stride * static_cast<size_t>(dst_h);
  if (src_bytes > kMaxSrcBytes || dst_bytes > kMaxDstBytes) return -1;

  uint8_t* src = static_cast<uint8_t*>(malloc(src_bytes));
  uint8_t* dst = static_cast<uint8_t*>(malloc(dst_bytes));
  if (src && dst) {
    const uint8_t* pix = data + 10;
    size_t npix = size - 10;
    if (npix == 0) {
      memset(src, 0, src_bytes);
    } else {
      // Tile by doubling: copy the payload once, then the filled prefix onto the rest.
      size_t filled = npix < src_bytes ? npix : src_bytes;
      memcpy(src, pix, filled);
      while (filled < src_bytes) {
        size_t n = src_bytes - filled < filled ? src_bytes - filled : filled;
        memcpy(src + filled, src, n);
        filled += n;
      }
    }
    libyuv::ARGBScale(src, static_cast<int>(src_stride), src_w, invert ? -src_h : src_h, dst,
                      static_cast<int>(dst_stride), dst_w, dst_h, filter);
  }
  free(src);
  free(dst);
  return 0;
}
