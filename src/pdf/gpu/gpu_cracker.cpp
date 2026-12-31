#include "pdf/gpu/gpu_cracker.h"

#ifdef _WIN32

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "pdf/encryption/standard_security_utils.h"
#include "pdf/pdf_parser.h"

// ---------------------------------------------------------------------------
// Minimal OpenCL API, loaded from OpenCL.dll at runtime so no SDK/import lib
// is needed. Only the handful of entry points we use are declared.
// ---------------------------------------------------------------------------
namespace {

using cl_int = int;
using cl_uint = unsigned int;
using cl_ulong = unsigned long long;
using cl_bool = unsigned int;
using cl_bitfield = unsigned long long;
using cl_platform_id = void*;
using cl_device_id = void*;
using cl_context = void*;
using cl_command_queue = void*;
using cl_mem = void*;
using cl_program = void*;
using cl_kernel = void*;
using cl_event = void*;
using cl_device_type = cl_bitfield;
using cl_mem_flags = cl_bitfield;
using cl_context_properties = intptr_t;
using cl_command_queue_properties = cl_bitfield;

constexpr cl_int CL_SUCCESS = 0;
constexpr cl_device_type CL_DEVICE_TYPE_GPU = (1 << 2);
constexpr cl_uint CL_DEVICE_NAME = 0x102B;
constexpr cl_uint CL_DEVICE_MAX_COMPUTE_UNITS = 0x1002;
constexpr cl_uint CL_DEVICE_GLOBAL_MEM_SIZE = 0x101F;
constexpr cl_uint CL_PROGRAM_BUILD_LOG = 0x1183;
constexpr cl_mem_flags CL_MEM_READ_ONLY = (1 << 2);
constexpr cl_mem_flags CL_MEM_WRITE_ONLY = (1 << 1);
constexpr cl_mem_flags CL_MEM_READ_WRITE = (1 << 0);
constexpr cl_mem_flags CL_MEM_COPY_HOST_PTR = (1 << 5);
constexpr cl_bool CL_TRUE = 1;

struct CL {
    HMODULE lib = nullptr;
    cl_int (*GetPlatformIDs)(cl_uint, cl_platform_id*, cl_uint*) = nullptr;
    cl_int (*GetDeviceIDs)(cl_platform_id, cl_device_type, cl_uint, cl_device_id*, cl_uint*) = nullptr;
    cl_int (*GetDeviceInfo)(cl_device_id, cl_uint, size_t, void*, size_t*) = nullptr;
    cl_context (*CreateContext)(const cl_context_properties*, cl_uint, const cl_device_id*,
                                void*, void*, cl_int*) = nullptr;
    cl_command_queue (*CreateCommandQueue)(cl_context, cl_device_id, cl_command_queue_properties,
                                           cl_int*) = nullptr;
    cl_command_queue (*CreateCommandQueueWithProperties)(cl_context, cl_device_id, const cl_ulong*,
                                                         cl_int*) = nullptr;
    cl_program (*CreateProgramWithSource)(cl_context, cl_uint, const char**, const size_t*,
                                          cl_int*) = nullptr;
    cl_int (*BuildProgram)(cl_program, cl_uint, const cl_device_id*, const char*, void*, void*) = nullptr;
    cl_int (*GetProgramBuildInfo)(cl_program, cl_device_id, cl_uint, size_t, void*, size_t*) = nullptr;
    cl_kernel (*CreateKernel)(cl_program, const char*, cl_int*) = nullptr;
    cl_int (*SetKernelArg)(cl_kernel, cl_uint, size_t, const void*) = nullptr;
    cl_mem (*CreateBuffer)(cl_context, cl_mem_flags, size_t, void*, cl_int*) = nullptr;
    cl_int (*EnqueueWriteBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, const void*,
                                 cl_uint, const cl_event*, cl_event*) = nullptr;
    cl_int (*EnqueueReadBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, void*, cl_uint,
                                const cl_event*, cl_event*) = nullptr;
    cl_int (*EnqueueNDRangeKernel)(cl_command_queue, cl_kernel, cl_uint, const size_t*, const size_t*,
                                   const size_t*, cl_uint, const cl_event*, cl_event*) = nullptr;
    cl_int (*Finish)(cl_command_queue) = nullptr;
    cl_int (*ReleaseMemObject)(cl_mem) = nullptr;
    cl_int (*ReleaseKernel)(cl_kernel) = nullptr;
    cl_int (*ReleaseProgram)(cl_program) = nullptr;
    cl_int (*ReleaseCommandQueue)(cl_command_queue) = nullptr;
    cl_int (*ReleaseContext)(cl_context) = nullptr;

    bool ok() const {
        return lib && GetPlatformIDs && GetDeviceIDs && GetDeviceInfo && CreateContext &&
               CreateProgramWithSource && BuildProgram && GetProgramBuildInfo && CreateKernel &&
               SetKernelArg && CreateBuffer && EnqueueWriteBuffer && EnqueueReadBuffer &&
               EnqueueNDRangeKernel && Finish &&
               (CreateCommandQueue || CreateCommandQueueWithProperties);
    }
};

template <class T>
void load(CL& cl, T& fn, const char* name) {
    fn = reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(cl.lib, name)));
}

CL& opencl() {
    static CL cl = [] {
        CL c;
        c.lib = LoadLibraryA("OpenCL.dll");
        if (!c.lib) return c;
        load(c, c.GetPlatformIDs, "clGetPlatformIDs");
        load(c, c.GetDeviceIDs, "clGetDeviceIDs");
        load(c, c.GetDeviceInfo, "clGetDeviceInfo");
        load(c, c.CreateContext, "clCreateContext");
        load(c, c.CreateCommandQueue, "clCreateCommandQueue");
        load(c, c.CreateCommandQueueWithProperties, "clCreateCommandQueueWithProperties");
        load(c, c.CreateProgramWithSource, "clCreateProgramWithSource");
        load(c, c.BuildProgram, "clBuildProgram");
        load(c, c.GetProgramBuildInfo, "clGetProgramBuildInfo");
        load(c, c.CreateKernel, "clCreateKernel");
        load(c, c.SetKernelArg, "clSetKernelArg");
        load(c, c.CreateBuffer, "clCreateBuffer");
        load(c, c.EnqueueWriteBuffer, "clEnqueueWriteBuffer");
        load(c, c.EnqueueReadBuffer, "clEnqueueReadBuffer");
        load(c, c.EnqueueNDRangeKernel, "clEnqueueNDRangeKernel");
        load(c, c.Finish, "clFinish");
        load(c, c.ReleaseMemObject, "clReleaseMemObject");
        load(c, c.ReleaseKernel, "clReleaseKernel");
        load(c, c.ReleaseProgram, "clReleaseProgram");
        load(c, c.ReleaseCommandQueue, "clReleaseCommandQueue");
        load(c, c.ReleaseContext, "clReleaseContext");
        return c;
    }();
    return cl;
}

// ---------------------------------------------------------------------------
// Device kernel: MD5 + RC4 + the exact R2/R3/R4 user-password check, mirroring
// standard_security_utils.cpp. Only MD5 and RC4 are needed (AES is used to
// decrypt content, never to validate the password for these revisions).
// ---------------------------------------------------------------------------
const char* kKernelSource = R"CLC(
__constant uchar PADDING[32] = {
  0x28,0xBF,0x4E,0x5E,0x4E,0x75,0x8A,0x41,0x64,0x00,0x4E,0x56,0xFF,0xFA,0x01,0x08,
  0x2E,0x2E,0x00,0xB6,0xD0,0x68,0x3E,0x80,0x2F,0x0C,0xA9,0xFE,0x64,0x53,0x69,0x7A};

__constant uint MD5_K[64] = {
  0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
  0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
  0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
  0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
  0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
  0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
  0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
  0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};

__constant uint MD5_S[64] = {
  7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
  5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
  4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
  6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21};

__attribute__((noinline))
void md5(const uchar* msg, uint len, uchar* out) {
  uchar buf[128];
  for (uint i = 0; i < len; ++i) buf[i] = msg[i];
  uint total = len;
  buf[total++] = 0x80;
  while ((total % 64) != 56) buf[total++] = 0;
  ulong bits = (ulong)len * 8;
  for (int i = 0; i < 8; ++i) buf[total++] = (uchar)(bits >> (8 * i));

  uint a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  uint nblocks = total / 64;
  for (uint blk = 0; blk < nblocks; ++blk) {
    uint M[16];
    for (int i = 0; i < 16; ++i) {
      uint o = blk * 64 + i * 4;
      M[i] = (uint)buf[o] | ((uint)buf[o+1] << 8) | ((uint)buf[o+2] << 16) | ((uint)buf[o+3] << 24);
    }
    uint A = a0, B = b0, C = c0, D = d0;
    for (int i = 0; i < 64; ++i) {
      uint F; int g;
      if (i < 16)      { F = (B & C) | (~B & D);       g = i; }
      else if (i < 32) { F = (D & B) | (~D & C);       g = (5 * i + 1) & 15; }
      else if (i < 48) { F = B ^ C ^ D;                g = (3 * i + 5) & 15; }
      else             { F = C ^ (B | ~D);             g = (7 * i) & 15; }
      F = F + A + MD5_K[i] + M[g];
      A = D; D = C; C = B;
      B = B + rotate(F, MD5_S[i]);
    }
    a0 += A; b0 += B; c0 += C; d0 += D;
  }
  uint v[4] = { a0, b0, c0, d0 };
  for (int i = 0; i < 4; ++i) {
    out[i*4+0] = (uchar)(v[i] & 0xff);
    out[i*4+1] = (uchar)((v[i] >> 8) & 0xff);
    out[i*4+2] = (uchar)((v[i] >> 16) & 0xff);
    out[i*4+3] = (uchar)((v[i] >> 24) & 0xff);
  }
}

__attribute__((noinline))
void rc4(const uchar* key, uint klen, uchar* data, uint dlen) {
  uchar s[256];
  for (int i = 0; i < 256; ++i) s[i] = (uchar)i;
  uint j = 0;
  for (int i = 0; i < 256; ++i) {
    j = (j + s[i] + key[i % klen]) & 255;
    uchar t = s[i]; s[i] = s[j]; s[j] = t;
  }
  uint x = 0, y = 0;
  for (uint i = 0; i < dlen; ++i) {
    x = (x + 1) & 255;
    y = (y + s[x]) & 255;
    uchar t = s[x]; s[x] = s[y]; s[y] = t;
    data[i] ^= s[(s[x] + s[y]) & 255];
  }
}

int verify_user(const uchar* cand, uint clen,
                __constant uchar* O, __constant uchar* ID, uint idlen,
                int perms, int R, uint keyBytes, int encMeta, __constant uchar* U) {
  uchar data[160];
  uint dl = 0;
  for (uint i = 0; i < 32; ++i) data[dl++] = (i < clen) ? cand[i] : PADDING[i - clen];
  for (uint i = 0; i < 32; ++i) data[dl++] = O[i];
  uint p = (uint)perms;
  data[dl++] = (uchar)(p & 0xff);
  data[dl++] = (uchar)((p >> 8) & 0xff);
  data[dl++] = (uchar)((p >> 16) & 0xff);
  data[dl++] = (uchar)((p >> 24) & 0xff);
  for (uint i = 0; i < idlen; ++i) data[dl++] = ID[i];
  if (R >= 4 && !encMeta) { data[dl++] = 0xff; data[dl++] = 0xff; data[dl++] = 0xff; data[dl++] = 0xff; }

  uchar hash[16];
  md5(data, dl, hash);
  if (R >= 3) {
    for (int it = 0; it < 50; ++it) {
      uchar tmp[16];
      md5(hash, keyBytes, tmp);
      for (int k = 0; k < 16; ++k) hash[k] = tmp[k];
    }
  }
  uchar key[16];
  for (uint k = 0; k < keyBytes; ++k) key[k] = hash[k];

  if (R <= 2) {
    uchar buf[32];
    for (int i = 0; i < 32; ++i) buf[i] = PADDING[i];
    rc4(key, keyBytes, buf, 32);
    for (int i = 0; i < 32; ++i) if (buf[i] != U[i]) return 0;
    return 1;
  }
  uchar din[128];
  uint dn = 0;
  for (int i = 0; i < 32; ++i) din[dn++] = PADDING[i];
  for (uint i = 0; i < idlen; ++i) din[dn++] = ID[i];
  uchar dg[16];
  md5(din, dn, dg);
  uchar buf[16];
  for (int i = 0; i < 16; ++i) buf[i] = dg[i];
  rc4(key, keyBytes, buf, 16);
  for (int it = 1; it <= 19; ++it) {
    uchar ik[16];
    for (uint k = 0; k < keyBytes; ++k) ik[k] = key[k] ^ (uchar)it;
    rc4(ik, keyBytes, buf, 16);
  }
  for (int i = 0; i < 16; ++i) if (buf[i] != U[i]) return 0;
  return 1;
}

__kernel void brute(ulong base, uint length, uint alen, __constant uchar* alphabet,
                    __constant uchar* O, __constant uchar* ID, uint idlen,
                    int perms, int R, uint keyBytes, int encMeta, __constant uchar* U,
                    ulong count, __global uint* result) {
  ulong gid = get_global_id(0);
  if (gid >= count) return;
  ulong idx = base + gid;
  uchar cand[40];
  ulong t = idx;
  for (int j = (int)length - 1; j >= 0; --j) { cand[j] = alphabet[t % alen]; t /= alen; }
  if (verify_user(cand, length, O, ID, idlen, perms, R, keyBytes, encMeta, U)) {
    result[0] = 1;  // only the real password matches, so no race
    result[1] = (uint)(idx & 0xffffffff);
    result[2] = (uint)(idx >> 32);
  }
}

__kernel void verify_batch(__global const uchar* blob, __global const uint* offs,
                           __global const uint* lens, uint ncand,
                           __constant uchar* O, __constant uchar* ID, uint idlen,
                           int perms, int R, uint keyBytes, int encMeta, __constant uchar* U,
                           __global uint* result) {
  uint gid = get_global_id(0);
  if (gid >= ncand) return;
  uint l = lens[gid];
  if (l > 32) l = 32;
  uint o = offs[gid];
  uchar cand[40];
  for (uint i = 0; i < l; ++i) cand[i] = blob[o + i];
  if (verify_user(cand, l, O, ID, idlen, perms, R, keyBytes, encMeta, U)) {
    result[0] = 1;
    result[1] = gid;
  }
}
)CLC";

// ---------------------------------------------------------------------------
// Host side.
// ---------------------------------------------------------------------------
struct EncParams {
    int revision = 0;
    int key_bytes = 0;
    int perms = 0;
    int enc_meta = 1;
    std::vector<unsigned char> O, U, ID;
    std::string label;
};

bool build_params(const unlock_pdf::pdf::PDFEncryptInfo& info, EncParams& e) {
    e.revision = info.revision;
    int bits = info.length > 0 ? info.length : (info.revision <= 2 ? 40 : 128);
    e.key_bytes = bits / 8;
    e.perms = info.permissions;
    e.enc_meta = info.encrypt_metadata ? 1 : 0;
    e.O.assign(info.o_string.begin(), info.o_string.end());
    e.U.assign(info.u_string.begin(), info.u_string.end());
    e.ID.assign(info.id.begin(), info.id.end());
    if (e.ID.size() > 32) e.ID.resize(32);
    if (e.O.size() < 32 || e.U.size() < (e.revision <= 2 ? 32u : 16u) || e.key_bytes <= 0 ||
        e.key_bytes > 16)
        return false;
    e.O.resize(32);
    bool aes = info.crypt_filter_method.find("AES") != std::string::npos ||
               info.sub_filter.find("AES") != std::string::npos;
    if (e.revision <= 2) e.label = "RC4-40 (R2)";
    else if (e.revision == 3) e.label = "RC4-128 (R3)";
    else e.label = aes ? "AES-128 (R4)" : "RC4-128 (R4)";
    return true;
}

std::string build_alphabet(const unlock_pdf::util::WordlistOptions& o) {
    if (o.use_custom_characters) return o.custom_characters;
    std::string a;
    if (o.include_uppercase) a += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (o.include_lowercase) a += "abcdefghijklmnopqrstuvwxyz";
    if (o.include_digits) a += "0123456789";
    if (o.include_special) a += "!\"#$%&'()*+,-./:;<=>?@[]^_{|}~";
    return a;
}

std::string idx_to_cand(std::uint64_t idx, int L, const std::string& a) {
    std::string s(L, ' ');
    std::uint64_t base = a.size();
    for (int j = L - 1; j >= 0; --j) { s[j] = a[idx % base]; idx /= base; }
    return s;
}

// alen^L with overflow guard.
bool pow_u64(std::uint64_t alen, int L, std::uint64_t& out) {
    std::uint64_t r = 1;
    for (int i = 0; i < L; ++i) {
        if (r > (std::uint64_t)-1 / alen) return false;
        r *= alen;
    }
    out = r;
    return true;
}

bool show_candidate_env() { return std::getenv("UNLOCK_PDF_SHOW_CANDIDATE") != nullptr; }

// One live OpenCL context bound to a device + both kernels.
struct GpuCtx {
    CL* cl = nullptr;
    cl_context ctx = nullptr;
    cl_command_queue q = nullptr;
    cl_program prog = nullptr;
    cl_kernel kBrute = nullptr;
    cl_kernel kBatch = nullptr;
    cl_device_id dev = nullptr;
    cl_mem bO = nullptr, bID = nullptr, bU = nullptr, bAlpha = nullptr, bResult = nullptr;

    ~GpuCtx() {
        if (!cl) return;
        for (cl_mem m : {bO, bID, bU, bAlpha, bResult}) if (m) cl->ReleaseMemObject(m);
        if (kBrute) cl->ReleaseKernel(kBrute);
        if (kBatch) cl->ReleaseKernel(kBatch);
        if (prog) cl->ReleaseProgram(prog);
        if (q) cl->ReleaseCommandQueue(q);
        if (ctx) cl->ReleaseContext(ctx);
    }
};

bool device_at(CL& cl, int ordinal, cl_platform_id& plat, cl_device_id& dev) {
    cl_platform_id plats[16];
    cl_uint np = 0;
    if (cl.GetPlatformIDs(16, plats, &np) != CL_SUCCESS) return false;
    int n = 0;
    for (cl_uint i = 0; i < np; ++i) {
        cl_device_id devs[16];
        cl_uint nd = 0;
        if (cl.GetDeviceIDs(plats[i], CL_DEVICE_TYPE_GPU, 16, devs, &nd) != CL_SUCCESS) continue;
        for (cl_uint j = 0; j < nd; ++j) {
            if (n == ordinal) { plat = plats[i]; dev = devs[j]; return true; }
            ++n;
        }
    }
    return false;
}

bool init_gpu(GpuCtx& g, const EncParams& e, const std::string& alphabet, int ordinal) {
    CL& cl = opencl();
    if (!cl.ok()) return false;
    g.cl = &cl;
    cl_platform_id plat = nullptr;
    if (!device_at(cl, ordinal, plat, g.dev)) return false;

    cl_context_properties props[3] = {0x1084 /*CL_CONTEXT_PLATFORM*/, (cl_context_properties)plat, 0};
    cl_int err = CL_SUCCESS;
    g.ctx = cl.CreateContext(props, 1, &g.dev, nullptr, nullptr, &err);
    if (!g.ctx || err != CL_SUCCESS) return false;
    if (cl.CreateCommandQueueWithProperties)
        g.q = cl.CreateCommandQueueWithProperties(g.ctx, g.dev, nullptr, &err);
    else
        g.q = cl.CreateCommandQueue(g.ctx, g.dev, 0, &err);
    if (!g.q || err != CL_SUCCESS) return false;

    size_t srclen = std::strlen(kKernelSource);
    g.prog = cl.CreateProgramWithSource(g.ctx, 1, &kKernelSource, &srclen, &err);
    if (!g.prog || err != CL_SUCCESS) return false;
    const char* build_opts = std::getenv("UNLOCK_PDF_CL_OPTS");
    if (cl.BuildProgram(g.prog, 1, &g.dev, build_opts ? build_opts : "", nullptr, nullptr) != CL_SUCCESS) {
        std::vector<char> log(8192);
        size_t got = 0;
        cl.GetProgramBuildInfo(g.prog, g.dev, CL_PROGRAM_BUILD_LOG, log.size(), log.data(), &got);
        std::cerr << "GPU kernel build failed:\n" << std::string(log.data(), got) << std::endl;
        return false;
    }
    g.kBrute = cl.CreateKernel(g.prog, "brute", &err);
    g.kBatch = cl.CreateKernel(g.prog, "verify_batch", &err);
    if (!g.kBrute || !g.kBatch) return false;

    auto mk = [&](cl_mem_flags f, size_t sz, const void* p) {
        return cl.CreateBuffer(g.ctx, f | (p ? CL_MEM_COPY_HOST_PTR : 0), sz, (void*)p, &err);
    };
    g.bO = mk(CL_MEM_READ_ONLY, e.O.size(), e.O.data());
    g.bU = mk(CL_MEM_READ_ONLY, e.U.size(), e.U.data());
    g.bID = mk(CL_MEM_READ_ONLY, e.ID.empty() ? 1 : e.ID.size(), e.ID.empty() ? "\0" : (const void*)e.ID.data());
    g.bAlpha = mk(CL_MEM_READ_ONLY, alphabet.size(), alphabet.data());
    g.bResult = cl.CreateBuffer(g.ctx, CL_MEM_READ_WRITE, 3 * sizeof(cl_uint), nullptr, &err);
    return g.bO && g.bU && g.bID && g.bAlpha && g.bResult;
}

}  // namespace

namespace unlock_pdf::pdf::gpu {

bool opencl_runtime_available() { return opencl().ok(); }

std::vector<GpuDevice> list_devices() {
    std::vector<GpuDevice> out;
    CL& cl = opencl();
    if (!cl.ok()) return out;
    cl_platform_id plats[16];
    cl_uint np = 0;
    if (cl.GetPlatformIDs(16, plats, &np) != CL_SUCCESS) return out;
    for (cl_uint i = 0; i < np; ++i) {
        cl_device_id devs[16];
        cl_uint nd = 0;
        if (cl.GetDeviceIDs(plats[i], CL_DEVICE_TYPE_GPU, 16, devs, &nd) != CL_SUCCESS) continue;
        for (cl_uint j = 0; j < nd; ++j) {
            GpuDevice d;
            d.platform_index = (int)i;
            d.device_index = (int)j;
            char name[256] = {0};
            cl.GetDeviceInfo(devs[j], CL_DEVICE_NAME, sizeof(name), name, nullptr);
            d.name = name;
            cl_uint cu = 0;
            cl.GetDeviceInfo(devs[j], CL_DEVICE_MAX_COMPUTE_UNITS, sizeof(cu), &cu, nullptr);
            d.compute_units = cu;
            cl_ulong mem = 0;
            cl.GetDeviceInfo(devs[j], CL_DEVICE_GLOBAL_MEM_SIZE, sizeof(mem), &mem, nullptr);
            d.global_mem = mem;
            out.push_back(std::move(d));
        }
    }
    return out;
}

bool is_supported(const PDFEncryptInfo& info) {
    if (!info.encrypted || info.has_recipients) return false;
    if (!(info.filter.empty() || info.filter == "Standard")) return false;
    if (info.version >= 5 || info.revision < 2 || info.revision > 4) return false;
    if (info.u_string.empty() || info.o_string.empty()) return false;
    EncParams e;
    return build_params(info, e);
}

bool crack(const std::string& pdf_path,
           const unlock_pdf::util::WordlistOptions& brute_opts,
           const std::string& wordlist_path,
           CrackResult& result,
           int device_ordinal,
           bool use_cpu,
           unsigned cpu_threads) {
    result = CrackResult{};
    PDFEncryptInfo info;
    if (!read_pdf_encrypt_info(pdf_path, info)) return false;
    if (!is_supported(info)) {
        std::cerr << "Error: GPU acceleration supports standard RC4/AES-128 (R2-R4) only for this "
                     "build; use --device cpu." << std::endl;
        return false;
    }
    EncParams e;
    if (!build_params(info, e)) return false;

    std::string alphabet;
    bool brute = wordlist_path.empty();
    if (brute) {
        alphabet = build_alphabet(brute_opts);
        if (alphabet.empty()) {
            std::cerr << "Error: character set is empty" << std::endl;
            return false;
        }
    }

    GpuCtx g;
    if (!init_gpu(g, e, brute ? alphabet : std::string(1, ' '), device_ordinal)) {
        std::cerr << "Error: could not initialise the OpenCL device." << std::endl;
        return false;
    }
    CL& cl = *g.cl;

    std::cout << "\nStarting " << (use_cpu ? "GPU+CPU" : "GPU") << " password "
              << (brute ? "brute-force" : "search") << " [" << e.label << "] on device "
              << device_ordinal << std::endl;

    const bool show_cand = show_candidate_env();
    std::atomic<bool> found{false};
    std::atomic<std::uint64_t> tried{0};
    std::mutex result_mu;
    std::string found_pw;
    auto start = std::chrono::steady_clock::now();

    auto report_found = [&](const std::string& pw) {
        std::lock_guard<std::mutex> lk(result_mu);
        if (!found.exchange(true)) {
            found_pw = pw;
            std::cout << "\nPASSWORD FOUND [" << (use_cpu ? "GPU+CPU " : "GPU ") << e.label
                      << "]: " << pw << std::endl;
        }
    };
    auto progress = [&](const std::string& sample) {
        std::cout << "\rPasswords tried: " << tried.load() << std::flush;
        if (show_cand && !sample.empty()) std::cout << "\nCANDIDATE:" << sample << std::flush;
    };

    // CPU verify uses the proven reference routine, guaranteeing identical results.
    auto cpu_check = [&](const std::string& pw) {
        return standard_security::check_user_password(pw, info, e.revision, e.key_bytes * 8);
    };

    if (cpu_threads == 0) cpu_threads = std::thread::hardware_concurrency();
    if (cpu_threads == 0) cpu_threads = 4;

    if (brute) {
        const std::uint64_t GPU_CHUNK = 1u << 22;  // 4M candidates per GPU enqueue
        const std::uint64_t CPU_CHUNK = 1u << 14;  // 16K candidates per CPU grab
        cl_uint zero3[3] = {0, 0, 0};
        cl.EnqueueWriteBuffer(g.q, g.bResult, CL_TRUE, 0, sizeof(zero3), zero3, 0, nullptr, nullptr);

        for (int L = (int)brute_opts.min_length; L <= (int)brute_opts.max_length && !found; ++L) {
            std::uint64_t total = 0;
            if (!pow_u64(alphabet.size(), L, total)) {
                std::cout << "\n(length " << L << " is too large to enumerate, skipped)" << std::endl;
                continue;
            }
            std::atomic<std::uint64_t> cursor{0};

            auto gpu_worker = [&]() {
                cl_uint alen = (cl_uint)alphabet.size();
                cl_uint uL = (cl_uint)L, idlen = (cl_uint)e.ID.size(), kb = (cl_uint)e.key_bytes;
                cl_int perms = e.perms, R = e.revision, em = e.enc_meta;
                while (!found) {
                    std::uint64_t base = cursor.fetch_add(GPU_CHUNK);
                    if (base >= total) break;
                    std::uint64_t n = total - base;
                    if (n > GPU_CHUNK) n = GPU_CHUNK;
                    cl_ulong clbase = base, clcount = n;
                    int a = 0;
                    cl.SetKernelArg(g.kBrute, a++, sizeof(clbase), &clbase);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(uL), &uL);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(alen), &alen);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(cl_mem), &g.bAlpha);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(cl_mem), &g.bO);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(cl_mem), &g.bID);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(idlen), &idlen);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(perms), &perms);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(R), &R);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(kb), &kb);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(em), &em);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(cl_mem), &g.bU);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(clcount), &clcount);
                    cl.SetKernelArg(g.kBrute, a++, sizeof(cl_mem), &g.bResult);
                    size_t gws = (size_t)n;
                    if (cl.EnqueueNDRangeKernel(g.q, g.kBrute, 1, nullptr, &gws, nullptr, 0, nullptr,
                                                nullptr) != CL_SUCCESS)
                        break;
                    cl.Finish(g.q);
                    tried.fetch_add(n);
                    cl_uint res[3] = {0, 0, 0};
                    cl.EnqueueReadBuffer(g.q, g.bResult, CL_TRUE, 0, sizeof(res), res, 0, nullptr,
                                         nullptr);
                    if (res[0]) {
                        std::uint64_t idx = ((std::uint64_t)res[2] << 32) | res[1];
                        report_found(idx_to_cand(idx, L, alphabet));
                        break;
                    }
                    progress(idx_to_cand(base, L, alphabet));
                }
            };

            auto cpu_worker = [&]() {
                while (!found) {
                    std::uint64_t base = cursor.fetch_add(CPU_CHUNK);
                    if (base >= total) break;
                    std::uint64_t end = base + CPU_CHUNK;
                    if (end > total) end = total;
                    for (std::uint64_t i = base; i < end && !found; ++i) {
                        if (cpu_check(idx_to_cand(i, L, alphabet))) {
                            report_found(idx_to_cand(i, L, alphabet));
                            break;
                        }
                    }
                    tried.fetch_add(end - base);
                }
            };

            std::thread gpu(gpu_worker);
            std::vector<std::thread> cpus;
            if (use_cpu)
                for (unsigned t = 0; t < cpu_threads; ++t) cpus.emplace_back(cpu_worker);
            gpu.join();
            for (auto& t : cpus) t.join();
        }
    } else {
        // Wordlist: a shared producer hands disjoint line batches to GPU and CPU.
        std::ifstream in(wordlist_path, std::ios::binary);
        if (!in) {
            std::cerr << "Error: unable to open wordlist: " << wordlist_path << std::endl;
            return false;
        }
        std::mutex read_mu;
        auto take = [&](std::size_t max_lines, std::vector<std::string>& out) {
            std::lock_guard<std::mutex> lk(read_mu);
            out.clear();
            std::string line;
            while (out.size() < max_lines && std::getline(in, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (!line.empty()) out.push_back(line);
            }
            return !out.empty();
        };

        const std::size_t GPU_BATCH = 1u << 16;
        const std::size_t CPU_BATCH = 2048;
        const cl_uint MAXLEN = 32;

        auto gpu_worker = [&]() {
            cl_uint idlen = (cl_uint)e.ID.size(), kb = (cl_uint)e.key_bytes;
            cl_int perms = e.perms, R = e.revision, em = e.enc_meta;
            std::vector<std::string> lines;
            std::vector<unsigned char> blob;
            std::vector<cl_uint> offs, lens;
            while (!found && take(GPU_BATCH, lines)) {
                blob.clear(); offs.clear(); lens.clear();
                for (auto& s : lines) {
                    cl_uint l = (cl_uint)std::min<std::size_t>(s.size(), MAXLEN);
                    offs.push_back((cl_uint)blob.size());
                    lens.push_back(l);
                    blob.insert(blob.end(), s.begin(), s.begin() + l);
                }
                if (blob.empty()) blob.push_back(0);
                cl_int err = 0;
                cl_mem bBlob = cl.CreateBuffer(g.ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR,
                                               blob.size(), blob.data(), &err);
                cl_mem bOffs = cl.CreateBuffer(g.ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR,
                                               offs.size() * sizeof(cl_uint), offs.data(), &err);
                cl_mem bLens = cl.CreateBuffer(g.ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR,
                                               lens.size() * sizeof(cl_uint), lens.data(), &err);
                cl_uint ncand = (cl_uint)lines.size();
                cl_uint zero3[3] = {0, 0, 0};
                cl.EnqueueWriteBuffer(g.q, g.bResult, CL_TRUE, 0, sizeof(zero3), zero3, 0, nullptr, nullptr);
                int a = 0;
                cl.SetKernelArg(g.kBatch, a++, sizeof(cl_mem), &bBlob);
                cl.SetKernelArg(g.kBatch, a++, sizeof(cl_mem), &bOffs);
                cl.SetKernelArg(g.kBatch, a++, sizeof(cl_mem), &bLens);
                cl.SetKernelArg(g.kBatch, a++, sizeof(ncand), &ncand);
                cl.SetKernelArg(g.kBatch, a++, sizeof(cl_mem), &g.bO);
                cl.SetKernelArg(g.kBatch, a++, sizeof(cl_mem), &g.bID);
                cl.SetKernelArg(g.kBatch, a++, sizeof(idlen), &idlen);
                cl.SetKernelArg(g.kBatch, a++, sizeof(perms), &perms);
                cl.SetKernelArg(g.kBatch, a++, sizeof(R), &R);
                cl.SetKernelArg(g.kBatch, a++, sizeof(kb), &kb);
                cl.SetKernelArg(g.kBatch, a++, sizeof(em), &em);
                cl.SetKernelArg(g.kBatch, a++, sizeof(cl_mem), &g.bU);
                cl.SetKernelArg(g.kBatch, a++, sizeof(cl_mem), &g.bResult);
                size_t gws = ncand;
                cl.EnqueueNDRangeKernel(g.q, g.kBatch, 1, nullptr, &gws, nullptr, 0, nullptr, nullptr);
                cl.Finish(g.q);
                tried.fetch_add(ncand);
                cl_uint res[3] = {0, 0, 0};
                cl.EnqueueReadBuffer(g.q, g.bResult, CL_TRUE, 0, sizeof(res), res, 0, nullptr, nullptr);
                if (res[0] && res[1] < lines.size()) report_found(lines[res[1]]);
                cl.ReleaseMemObject(bBlob);
                cl.ReleaseMemObject(bOffs);
                cl.ReleaseMemObject(bLens);
                progress(lines.empty() ? std::string() : lines.back());
            }
        };

        auto cpu_worker = [&]() {
            std::vector<std::string> lines;
            while (!found && take(CPU_BATCH, lines)) {
                for (auto& s : lines) {
                    if (found) break;
                    if (cpu_check(s)) { report_found(s); break; }
                }
                tried.fetch_add(lines.size());
            }
        };

        std::thread gpu(gpu_worker);
        std::vector<std::thread> cpus;
        if (use_cpu)
            for (unsigned t = 0; t < cpu_threads; ++t) cpus.emplace_back(cpu_worker);
        gpu.join();
        for (auto& t : cpus) t.join();
    }

    std::cout << std::endl;
    auto secs = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - start).count();
    std::cout << "\nFinished in " << secs << " seconds" << std::endl;
    result.passwords_tried = tried.load();
    result.total_passwords = tried.load();
    result.success = found.load();
    if (result.success) {
        result.password = found_pw;
        result.variant = (use_cpu ? "GPU+CPU " : "GPU ") + e.label;
        std::cout << "Password found: " << result.password << std::endl;
    } else {
        std::cout << "Password not found" << std::endl;
    }
    return true;
}

}  // namespace unlock_pdf::pdf::gpu

#else  // !_WIN32

// The OpenCL loader is written against the Win32 API (LoadLibraryW). On other
// platforms the GPU path is unavailable; the CLI/GUI fall back to the CPU engine.
namespace unlock_pdf::pdf::gpu {

bool opencl_runtime_available() { return false; }
std::vector<GpuDevice> list_devices() { return {}; }
bool is_supported(const PDFEncryptInfo&) { return false; }
bool crack(const std::string&, const unlock_pdf::util::WordlistOptions&, const std::string&,
           CrackResult&, int, bool, unsigned) {
    return false;
}

}  // namespace unlock_pdf::pdf::gpu

#endif  // _WIN32
