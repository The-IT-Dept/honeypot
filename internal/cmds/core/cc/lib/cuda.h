#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define NULLPTR ((void *)0)
#define CUDART_VERSION 13000
#define CUDA_VERSION 13000
typedef enum { cudaSuccess = 0, cudaErrorInvalidValue = 1, cudaErrorMemoryAllocation = 2, cudaErrorInvalidConfiguration = 9, cudaErrorInvalidDevicePointer = 17, cudaErrorNoDevice = 100, cudaErrorInvalidDevice = 101 } cudaError_t;
enum { cudaMemcpyHostToHost, cudaMemcpyHostToDevice, cudaMemcpyDeviceToHost, cudaMemcpyDeviceToDevice, cudaMemcpyDefault };
enum { cudaHostAllocDefault, cudaHostAllocPortable, cudaHostAllocMapped, cudaHostAllocWriteCombined = 4 };
typedef struct { unsigned x, y, z; } dim3;
typedef dim3 uint3;
typedef struct { int x, y; } int2;
typedef struct { int x, y, z, w; } int4;
typedef struct { float x, y; } float2;
typedef struct { float x, y, z; } float3;
typedef struct { float x, y, z, w; } float4;
#define make_int2(a, b) ((int2){(a), (b)})
#define make_float2(a, b) ((float2){(a), (b)})
#define make_float3(a, b, c) ((float3){(a), (b), (c)})
#define make_float4(a, b, c, d) ((float4){(a), (b), (c), (d)})
typedef struct { char bytes[16]; } cudaUUID_t;
typedef struct {
    char name[256];
    cudaUUID_t uuid;
    size_t totalGlobalMem, sharedMemPerBlock, totalConstMem, memPitch, textureAlignment, sharedMemPerMultiprocessor;
    int regsPerBlock, warpSize, maxThreadsPerBlock, maxThreadDim[3], maxGridSize[3], clockRate, major, minor, multiProcessorCount, kernelExecTimeoutEnabled, integrated, canMapHostMemory, computeMode, concurrentKernels, ECCEnabled, pciBusID, pciDeviceID, pciDomainID, tccDriver, asyncEngineCount, unifiedAddressing, memoryClockRate, memoryBusWidth, l2CacheSize, maxThreadsPerMultiProcessor, managedMemory, isMultiGpuBoard, computePreemptionSupported;
} cudaDeviceProp;
typedef int cudaEvent_t;
typedef int cudaStream_t;
long __cudaAsk(int card, int what);
void __cudaText(int card, int what, void *to, long most);
void __cudaHold(int card, long bytes);
void __cudaRun(int card, long nanoseconds, int wait);
static dim3 threadIdx, blockIdx, blockDim, gridDim;
static const int warpSize = 32;
static int __cudaAt;
static cudaError_t __cudaLast;
static struct { void *p; size_t n; int card; } __cudaHas[512];
static long __cudaSum[64];
#define __dim3_(a, b, c, ...) ((dim3){(a), (b), (c)})
#define __dim3(...) __dim3_(__VA_ARGS__, 1, 1, 1)
static cudaError_t __cudaSays(cudaError_t e) { if (e) __cudaLast = e; return e; }
static int __cudaCards(void) { return (int)__cudaAsk(0, 0); }
static cudaError_t cudaGetDeviceCount(int *n) { *n = __cudaCards(); return __cudaSays(*n ? cudaSuccess : cudaErrorNoDevice); }
static cudaError_t cudaSetDevice(int i) { if (!__cudaCards()) return __cudaSays(cudaErrorNoDevice); if (i < 0 || i >= __cudaCards()) return __cudaSays(cudaErrorInvalidDevice); __cudaAt = i; return cudaSuccess; }
static cudaError_t cudaGetDevice(int *i) { *i = __cudaAt; return __cudaSays(__cudaCards() ? cudaSuccess : cudaErrorNoDevice); }
static cudaError_t cudaMemGetInfo(size_t *left, size_t *all) { if (!__cudaCards()) return __cudaSays(cudaErrorNoDevice); *left = __cudaAsk(__cudaAt, 2); *all = __cudaAsk(__cudaAt, 1); return cudaSuccess; }
static cudaError_t cudaDriverGetVersion(int *v) { *v = 13000; return cudaSuccess; }
static cudaError_t cudaRuntimeGetVersion(int *v) { *v = 13000; return cudaSuccess; }
static cudaError_t cudaGetDeviceProperties(cudaDeviceProp *p, int i) {
    if (i < 0 || i >= __cudaCards()) return __cudaSays(cudaErrorInvalidDevice);
    memset(p, 0, sizeof *p);
    __cudaText(i, 0, p->name, sizeof p->name);
    __cudaText(i, 1, p->uuid.bytes, 16);
    p->totalGlobalMem = __cudaAsk(i, 1); p->multiProcessorCount = __cudaAsk(i, 3); p->major = 10; p->minor = __cudaAsk(i, 4); p->clockRate = __cudaAsk(i, 5) * 1000; p->memoryClockRate = __cudaAsk(i, 6) * 1000; p->pciBusID = __cudaAsk(i, 7); p->memoryBusWidth = __cudaAsk(i, 8); p->l2CacheSize = __cudaAsk(i, 9);
    p->sharedMemPerBlock = 49152; p->totalConstMem = 65536; p->memPitch = 2147483647; p->textureAlignment = 512; p->sharedMemPerMultiprocessor = 233472; p->regsPerBlock = 65536; p->warpSize = 32; p->maxThreadsPerBlock = 1024; p->maxThreadsPerMultiProcessor = 2048;
    p->maxThreadDim[0] = p->maxThreadDim[1] = 1024; p->maxThreadDim[2] = 64; p->maxGridSize[0] = 2147483647; p->maxGridSize[1] = p->maxGridSize[2] = 65535;
    p->canMapHostMemory = p->concurrentKernels = p->ECCEnabled = p->unifiedAddressing = p->managedMemory = p->computePreemptionSupported = 1; p->asyncEngineCount = 11;
    return cudaSuccess;
}
static cudaError_t __cudaMalloc(void **p, size_t n) {
    int i = 0;
    *p = NULL;
    if (!__cudaCards()) return __cudaSays(cudaErrorNoDevice);
    while (i < 512 && __cudaHas[i].p) i++;
    if (i == 512 || (long)n > __cudaAsk(__cudaAt, 2) || !(*p = malloc(n ? n : 1))) return __cudaSays(cudaErrorMemoryAllocation);
    __cudaHas[i].p = *p; __cudaHas[i].n = n; __cudaHas[i].card = __cudaAt;
    __cudaHold(__cudaAt, __cudaSum[__cudaAt] += n);
    return cudaSuccess;
}
#define cudaMalloc(p, n) __cudaMalloc((void **)(p), (n))
#define cudaMallocManaged(p, n, ...) __cudaMalloc((void **)(p), (n))
static cudaError_t __cudaMallocHost(void **p, size_t n) { return __cudaSays((*p = malloc(n)) ? cudaSuccess : cudaErrorMemoryAllocation); }
#define cudaMallocHost(p, n) __cudaMallocHost((void **)(p), (n))
#define cudaHostAlloc(p, n, f) __cudaMallocHost((void **)(p), (n))
static cudaError_t cudaFreeHost(void *p) { free(p); return cudaSuccess; }
static cudaError_t cudaFree(void *p) {
    if (!p) return cudaSuccess;
    for (int i = 0; i < 512; i++)
        if (__cudaHas[i].p == p) {
            __cudaHold(__cudaHas[i].card, __cudaSum[__cudaHas[i].card] -= __cudaHas[i].n);
            __cudaHas[i].p = NULL;
            free(p);
            return cudaSuccess;
        }
    return __cudaSays(cudaErrorInvalidDevicePointer);
}
static cudaError_t cudaMemcpy(void *to, const void *from, size_t n, int kind) {
    if (!__cudaCards()) return __cudaSays(cudaErrorNoDevice);
    if (kind < 0 || kind > 4 || (n && (!to || !from))) return __cudaSays(cudaErrorInvalidValue);
    memcpy(to, from, n);
    __cudaRun(__cudaAt, n * 1000000000.0 / __cudaAsk(__cudaAt, kind == cudaMemcpyDeviceToDevice ? 11 : 10), 1);
    return cudaSuccess;
}
#define cudaMemcpyAsync(to, from, n, kind, ...) cudaMemcpy(to, from, n, kind)
static cudaError_t cudaMemset(void *p, int c, size_t n) { if (!__cudaCards()) return __cudaSays(cudaErrorNoDevice); memset(p, c, n); return cudaSuccess; }
static cudaError_t cudaDeviceSynchronize(void) { if (!__cudaCards()) return __cudaSays(cudaErrorNoDevice); __cudaRun(__cudaAt, 0, 1); return cudaSuccess; }
#define cudaStreamSynchronize(s) cudaDeviceSynchronize()
static cudaError_t cudaStreamCreate(cudaStream_t *s) { *s = 1; return cudaSuccess; }
static cudaError_t cudaStreamDestroy(cudaStream_t s) { return cudaSuccess; }
static cudaError_t cudaDeviceReset(void) { __cudaHold(__cudaAt, -1); __cudaSum[__cudaAt] = 0; return cudaSuccess; }
static cudaError_t cudaDeviceCanAccessPeer(int *can, int a, int b) { *can = a != b; return cudaSuccess; }
static cudaError_t cudaPeekAtLastError(void) { return __cudaLast; }
static cudaError_t cudaGetLastError(void) { cudaError_t e = __cudaLast; __cudaLast = cudaSuccess; return e; }
static const char *cudaGetErrorString(cudaError_t e) {
    switch (e) {
    case cudaSuccess: return "no error";
    case cudaErrorInvalidValue: return "invalid argument";
    case cudaErrorMemoryAllocation: return "out of memory";
    case cudaErrorInvalidConfiguration: return "invalid configuration argument";
    case cudaErrorInvalidDevicePointer: return "invalid device pointer";
    case cudaErrorNoDevice: return "no CUDA-capable device is detected";
    case cudaErrorInvalidDevice: return "invalid device ordinal";
    }
    return "unrecognized error code";
}
static const char *cudaGetErrorName(cudaError_t e) { return e == 0 ? "cudaSuccess" : e == 1 ? "cudaErrorInvalidValue" : e == 2 ? "cudaErrorMemoryAllocation" : e == 9 ? "cudaErrorInvalidConfiguration" : e == 100 ? "cudaErrorNoDevice" : e == 101 ? "cudaErrorInvalidDevice" : "cudaErrorUnknown"; }
static long __cudaBegin(dim3 g, dim3 b) {
    if (!__cudaCards()) { __cudaSays(cudaErrorNoDevice); return 0; }
    if (!b.x || !b.y || !b.z || !g.x || !g.y || !g.z || b.x > 1024 || b.y > 1024 || b.z > 64 || (long)b.x * b.y * b.z > 1024) { __cudaSays(cudaErrorInvalidConfiguration); return 0; }
    gridDim = g; blockDim = b;
    blockIdx = threadIdx = (dim3){0, 0, 0};
    __cudaRun(__cudaAt, 4000 + (long)g.x * g.y * g.z * b.x * b.y * b.z / 40, 0);
    return 1;
}
static int __cudaNext(void) {
    if (++threadIdx.x < blockDim.x) return 1;
    threadIdx.x = 0;
    if (++threadIdx.y < blockDim.y) return 1;
    threadIdx.y = 0;
    if (++threadIdx.z < blockDim.z) return 1;
    threadIdx.z = 0;
    if (++blockIdx.x < gridDim.x) return 1;
    blockIdx.x = 0;
    if (++blockIdx.y < gridDim.y) return 1;
    blockIdx.y = 0;
    return ++blockIdx.z < gridDim.z;
}
#define __CUDA_LAUNCH(g, b) for (int __go = __cudaBegin(g, b); __go; __go = __cudaNext())
static int __cudaAddInt(int *p, int v) { int old = *p; *p += v; return old; }
static float __cudaAddFloat(float *p, float v) { float old = *p; *p += v; return old; }
#define atomicAdd(p, v) _Generic((p), float *: __cudaAddFloat, default: __cudaAddInt)((void *)(p), (v))
static void __outText(FILE *f, const char *s) { fputs(s, f); }
static void __outChar(FILE *f, char c) { fputc(c, f); }
static void __outLong(FILE *f, long v) { fprintf(f, "%ld", v); }
static void __outUnsigned(FILE *f, unsigned long v) { fprintf(f, "%lu", v); }
static void __outDouble(FILE *f, double v) { fprintf(f, "%g", v); }
static void __outPointer(FILE *f, const void *p) { fprintf(f, "%p", p); }
#define __out(f, v) _Generic((v), char *: __outText, const char *: __outText, char: __outChar, float: __outDouble, double: __outDouble, size_t: __outUnsigned, unsigned: __outUnsigned, long: __outLong, int: __outLong, bool: __outLong, cudaError_t: __outLong, default: __outPointer)(f, v)
