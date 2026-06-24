// nm_core.cuh - shared NeuroMorph hash core (host + device).
// Byte-for-byte identical to the upstream amd64 consensus hash; proven by the
// golden vector in neuromorph_gpu.cu. Included by both the benchmark and the
// pool miner so there is a single source of truth for the algorithm.
#ifndef NM_CORE_CUH
#define NM_CORE_CUH

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cuda_runtime.h>
#if defined(_MSC_VER)
#include <intrin.h>
#endif

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;

#define SCRATCH_BYTES (2u<<20)
#define SCRATCH_WORDS (SCRATCH_BYTES/8)
#define SCRATCH_MASK  ((u64)(SCRATCH_BYTES-8))
#define DATASET_BYTES (64u<<20)
#define DATASET_WORDS (DATASET_BYTES/8)
#define DATASET_MASK  ((u64)(DATASET_BYTES-8))
#define DATASET_READS 64
#define DATASET_HEIGHT 240
#define NUMOPS 15
#define MAXPROG 768

enum { opIADD,opIMUL,opIMULH,opIXOR,opIROTR,opINEG,opFADD,opFMUL,opFDIV,opFSQRT,
       opLOAD,opSTORE,opCBRANCH,opAESR,opXDOM };

struct Params {
    int  ProgSize;
    int  Loops;
    u64  BranchMask;
    u64  RotSalt;
    u8   OpTable[256];
    u8   AesKey[16];
    u8   DatasetKey[16];
};
struct Instr { u8 op,dst,src; u32 imm; };

__host__ __device__ static inline u64 mulhi64(u64 a, u64 b){
#if defined(__CUDA_ARCH__)
    return __umul64hi(a,b);
#elif defined(_MSC_VER)
    return __umulh(a,b);
#else
    return (u64)(((unsigned __int128)a*(unsigned __int128)b)>>64);
#endif
}

// ----------------------------- SHA-256 -------------------------------------
__host__ __device__ static inline u32 ror32(u32 x,int n){return (x>>n)|(x<<(32-n));}
__host__ __device__ static void sha256(const u8* msg, size_t len, u8 out[32]) {
    const u32 K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    u32 h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    auto compress=[&](const u8* p){
        u32 w[64];
        for(int t=0;t<16;t++) w[t]=(p[t*4]<<24)|(p[t*4+1]<<16)|(p[t*4+2]<<8)|p[t*4+3];
        for(int t=16;t<64;t++){
            u32 s0=ror32(w[t-15],7)^ror32(w[t-15],18)^(w[t-15]>>3);
            u32 s1=ror32(w[t-2],17)^ror32(w[t-2],19)^(w[t-2]>>10);
            w[t]=w[t-16]+s0+w[t-7]+s1;
        }
        u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int t=0;t<64;t++){
            u32 S1=ror32(e,6)^ror32(e,11)^ror32(e,25);
            u32 ch=(e&f)^((~e)&g);
            u32 t1=hh+S1+ch+K[t]+w[t];
            u32 S0=ror32(a,2)^ror32(a,13)^ror32(a,22);
            u32 maj=(a&b)^(a&c)^(b&c);
            u32 t2=S0+maj;
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    };
    size_t i=0;
    while(len-i>=64){ compress(msg+i); i+=64; }
    u8 tmp[128];
    size_t rem=len-i;
    for(size_t k=0;k<rem;k++) tmp[k]=msg[i+k];
    tmp[rem]=0x80;
    size_t padlen = (rem+1<=56)?64:128;
    for(size_t k=rem+1;k<padlen-8;k++) tmp[k]=0;
    u64 bitlen=(u64)len*8;
    for(int b=0;b<8;b++) tmp[padlen-1-b]=(u8)(bitlen>>(8*b));
    compress(tmp);
    if(padlen==128) compress(tmp+64);
    for(int k=0;k<8;k++){ out[k*4]=h[k]>>24; out[k*4+1]=h[k]>>16; out[k*4+2]=h[k]>>8; out[k*4+3]=h[k]; }
}

// ----------------------------- AES-128 -------------------------------------
__host__ __device__ static const u8* aes_sbox(){
    static const u8 S[256] = {
      0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
      0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
      0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
      0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
      0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
      0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
      0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
      0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
      0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
      0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
      0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
      0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
      0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
      0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
      0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
      0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};
    return S;
}
__host__ __device__ static inline u8 xtime(u8 x){ return (u8)((x<<1) ^ ((x>>7)*0x1b)); }
__host__ __device__ static void aes128_expand(const u8 key[16], u8 rk[176]){
    const u8* S=aes_sbox();
    for(int i=0;i<16;i++) rk[i]=key[i];
    u8 rcon=1;
    for(int i=16;i<176;i+=4){
        u8 t[4]={rk[i-4],rk[i-3],rk[i-2],rk[i-1]};
        if(i%16==0){
            u8 tmp=t[0]; t[0]=S[t[1]]^rcon; t[1]=S[t[2]]; t[2]=S[t[3]]; t[3]=S[tmp];
            rcon=xtime(rcon);
        }
        for(int j=0;j<4;j++) rk[i+j]=rk[i-16+j]^t[j];
    }
}
__host__ __device__ static void aes128_encrypt(const u8 rk[176], const u8 in[16], u8 out[16]){
    const u8* S=aes_sbox();
    u8 s[16];
    for(int i=0;i<16;i++) s[i]=in[i]^rk[i];
    for(int round=1;round<=10;round++){
        u8 t[16];
        t[0]=S[s[0]];  t[4]=S[s[4]];  t[8]=S[s[8]];   t[12]=S[s[12]];
        t[1]=S[s[5]];  t[5]=S[s[9]];  t[9]=S[s[13]];  t[13]=S[s[1]];
        t[2]=S[s[10]]; t[6]=S[s[14]]; t[10]=S[s[2]];  t[14]=S[s[6]];
        t[3]=S[s[15]]; t[7]=S[s[3]];  t[11]=S[s[7]];  t[15]=S[s[11]];
        if(round<10){
            for(int c=0;c<4;c++){
                u8 a0=t[c*4],a1=t[c*4+1],a2=t[c*4+2],a3=t[c*4+3];
                s[c*4]  =(u8)(xtime(a0)^(xtime(a1)^a1)^a2^a3);
                s[c*4+1]=(u8)(a0^xtime(a1)^(xtime(a2)^a2)^a3);
                s[c*4+2]=(u8)(a0^a1^xtime(a2)^(xtime(a3)^a3));
                s[c*4+3]=(u8)((xtime(a0)^a0)^a1^a2^xtime(a3));
            }
        } else {
            for(int i=0;i<16;i++) s[i]=t[i];
        }
        for(int i=0;i<16;i++) s[i]^=rk[round*16+i];
    }
    for(int i=0;i<16;i++) out[i]=s[i];
}

// little-endian helpers
__host__ __device__ static inline u64 ld64(const u8* p){ u64 v=0; for(int i=0;i<8;i++) v|=(u64)p[i]<<(8*i); return v; }
__host__ __device__ static inline void st64(u8* p,u64 v){ for(int i=0;i<8;i++) p[i]=(u8)(v>>(8*i)); }
__host__ __device__ static inline u32 ld32(const u8* p){ return (u32)p[0]|((u32)p[1]<<8)|((u32)p[2]<<16)|((u32)p[3]<<24); }
__host__ __device__ static inline double normFloat(u64 x){ u64 b=(0x3FFULL<<52)|(x&0x000FFFFFFFFFFFFFULL); double d; memcpy(&d,&b,8); return d; }
__host__ __device__ static inline u64 f2b(double d){ u64 v; memcpy(&v,&d,8); return v; }

// ------------------------- the NeuroMorph hash -----------------------------
__host__ __device__ static void nm_hash(
        const Params* p, const u8* header, int headerLen, u64 height,
        u64* scratch, Instr* prog, u8* taken, const u64* dataset, u8 out32[32])
{
    u8 sbuf[8+256]; memcpy(sbuf,"nm-seed|",8); memcpy(sbuf+8,header,headerLen);
    u8 seed[32]; sha256(sbuf,8+headerLen,seed);
    bool useDS = height>=DATASET_HEIGHT;
    {
        u8 kb[33]; memcpy(kb,seed,32); kb[32]=0x53;
        u8 key[32]; sha256(kb,33,key);
        u8 rk[176]; aes128_expand(key,rk);
        u8 ctr[16]; memcpy(ctr,key+16,16);
        u8 buf[16],o[16];
        for(u32 i=0;i<SCRATCH_WORDS;i+=2){
            st64(buf,(u64)i);
            for(int k=0;k<8;k++) buf[8+k]=ctr[8+k];
            aes128_encrypt(rk,buf,o);
            scratch[i]=ld64(o); scratch[i+1]=ld64(o+8);
        }
    }
    {
        u8 kb[33]; memcpy(kb,seed,32); kb[32]=0x50;
        u8 key[32]; sha256(kb,33,key);
        u8 rk[176]; aes128_expand(key,rk);
        u8 in[16]; memcpy(in,key+16,16);
        u8 o[16];
        int need=p->ProgSize*8, have=0;
        u8 stream[MAXPROG*8];
        while(have<need){
            aes128_encrypt(rk,in,o);
            for(int k=0;k<16;k++) stream[have+k]=o[k];
            have+=16;
            for(int k=0;k<16;k++) in[k]=o[k];
            st64(in, ld64(in)+1);
        }
        for(int i=0;i<p->ProgSize;i++){
            const u8* b=stream+i*8;
            prog[i].op=p->OpTable[b[0]]; prog[i].dst=b[1]; prog[i].src=b[2]; prog[i].imm=ld32(b+4);
        }
    }
    u64 r[16]; double f[8];
    for(int i=0;i<4;i++) r[i]=ld64(seed+i*8);
    for(int i=4;i<16;i++) r[i]=scratch[i]^p->RotSalt;
    for(int i=0;i<8;i++) f[i]=normFloat(scratch[16+i]);
    u8 aesRK[176]; aes128_expand(p->AesKey,aesRK);

    for(int loop=0;loop<p->Loops;loop++){
        for(int i=0;i<p->ProgSize;i++) taken[i]=0;
        int pc=0;
        while(pc<p->ProgSize){
            Instr ins=prog[pc];
            int d=ins.dst&15, s=ins.src&15;
            switch(ins.op){
            case opIADD: r[d]+=r[s]+(u64)ins.imm; break;
            case opIMUL: r[d]*=r[s]|1ULL; break;
            case opIMULH: r[d]=mulhi64(r[d],r[s])^(u64)ins.imm; break;
            case opIXOR: r[d]^=r[s]+p->RotSalt; break;
            case opIROTR:{ u64 n=(r[s]^(u64)ins.imm)&63; r[d]= n? (r[d]>>n)|(r[d]<<(64-n)) : r[d]; } break;
            case opINEG: r[d]=~r[d]+(u64)ins.imm; break;
            case opFADD: f[d&7]=f[d&7]+f[s&7]; break;
            case opFMUL: f[d&7]=f[d&7]*f[s&7]; break;
            case opFDIV: f[d&7]=f[d&7]/normFloat(f2b(f[s&7])); break;
            case opFSQRT:{ double v=f[d&7]; v=v<0?-v:v; f[d&7]=sqrt(v); } break;
            case opLOAD:{ u64 a=(r[s]+(u64)ins.imm)&SCRATCH_MASK; r[d]^=scratch[a>>3]; } break;
            case opSTORE:{ u64 a=(r[d]+(u64)ins.imm)&SCRATCH_MASK; scratch[a>>3]^=r[s]+(u64)loop; } break;
            case opCBRANCH:
                if(((r[d]+(u64)ins.imm)&p->BranchMask)==0 && taken[pc]<8){
                    taken[pc]++; int back=(int)(ins.imm%31)+1; pc-=back; if(pc<0) pc=0; continue;
                }
                break;
            case opAESR:{
                u64 a=(r[s]+(u64)ins.imm)&SCRATCH_MASK&~(u64)15; u64 w=a>>3;
                u8 ai[16],ao[16]; st64(ai,scratch[w]); st64(ai+8,scratch[w+1]);
                aes128_encrypt(aesRK,ai,ao);
                scratch[w]=ld64(ao); scratch[w+1]=ld64(ao+8);
                r[d]^=scratch[w];
            } break;
            case opXDOM:
                if((ins.imm&1)==0) r[d]^=f2b(f[s&7]);
                else f[d&7]=f[d&7]*normFloat(r[s]);
                break;
            }
            if(ins.op>=opFADD && ins.op<=opFSQRT){
                double v=f[d&7]; double av=v<0?-v:v;
                bool bad = (v!=v) || (av>1.7976931348623157e308) || (v==0.0);
                if(bad) f[d&7]=normFloat(r[d]|1ULL);
            }
            pc++;
        }
        if(useDS){
            u64 addr=(r[1]^p->RotSalt)&DATASET_MASK;
            for(int k=0;k<DATASET_READS;k++){
                u64 v=dataset[addr>>3];
                r[k&15]^=v;
                addr=(v+r[(k+1)&15]+(u64)loop)&DATASET_MASK;
            }
        }
        u64 base=((r[0]^((u64)loop*0x9E3779B97F4A7C15ULL))&SCRATCH_MASK)>>3;
        for(int i=0;i<16;i++) scratch[(base+(u64)i)%SCRATCH_WORDS]^=r[i];
        for(int i=0;i<8;i++) r[i+8]^=f2b(f[i]);
    }

    u64 fold[8]={0,0,0,0,0,0,0,0};
    for(u32 i=0;i<SCRATCH_WORDS;i+=8){
        fold[0]^=scratch[i];   fold[1]^=scratch[i+1]; fold[2]^=scratch[i+2]; fold[3]^=scratch[i+3];
        fold[4]^=scratch[i+4]; fold[5]^=scratch[i+5]; fold[6]^=scratch[i+6]; fold[7]^=scratch[i+7];
    }
    u8 ob[4+32+16*8+8*8+8*8]; int n=0;
    memcpy(ob,"NMv1",4); n=4;
    memcpy(ob+n,seed,32); n+=32;
    for(int i=0;i<16;i++){ st64(ob+n,r[i]); n+=8; }
    for(int i=0;i<8;i++){ st64(ob+n,f2b(f[i])); n+=8; }
    for(int i=0;i<8;i++){ st64(ob+n,fold[i]); n+=8; }
    sha256(ob,n,out32);
}

// ------------------------- DeriveParams (host) -----------------------------
static void deriveParams(const u8* epochSeed,int esLen, Params* p){
    u8 buf[64];
    memcpy(buf,"nm-params|",10); memcpy(buf+10,epochSeed,esLen);
    u8 h[32]; sha256(buf,10+esLen,h);
    p->ProgSize = 384 + (int)(((u32)h[0] | ((u32)h[1]<<8))%385);
    p->Loops = 32 + (int)(h[2]%33);
    p->BranchMask = (u64)0xFFull << (h[3]%24);
    p->RotSalt = ld64(h+4);
    memcpy(p->AesKey,h+12,16);
    memcpy(buf,"nm-dataset|",11); memcpy(buf+11,epochSeed,esLen);
    u8 dk[32]; sha256(buf,11+esLen,dk); memcpy(p->DatasetKey,dk,16);
    memcpy(buf,"nm-weights|",11); memcpy(buf+11,epochSeed,esLen);
    u8 wh[32]; sha256(buf,11+esLen,wh);
    int weights[NUMOPS], total=0;
    for(int i=0;i<NUMOPS;i++){ weights[i]=1+(int)(wh[i]%8); total+=weights[i]; }
    int idx=0;
    for(int op=0;op<NUMOPS;op++){
        int nn=weights[op]*256/total;
        if(op==NUMOPS-1) nn=256-idx;
        for(int j=0;j<nn && idx<256;j++){ p->OpTable[idx]=(u8)op; idx++; }
    }
    while(idx<256){ p->OpTable[idx]=(u8)((u32)wh[idx%32]%NUMOPS); idx++; }
}
static void epochSeed0(u8 out[32]){
    const char* s="cerebra/neuromorph/v1/epoch0/2026-06-11";
    sha256((const u8*)s,strlen(s),out);
}
// generate the shared 64 MiB dataset (host) for a given epoch key.
static void genDatasetHost(const u8 datasetKey[16], u64* ds){
    u8 rk[176]; aes128_expand(datasetKey,rk);
    u8 in[16],o[16];
    for(u32 i=0;i<DATASET_WORDS;i+=2){ st64(in,(u64)i); for(int k=8;k<16;k++) in[k]=0; aes128_encrypt(rk,in,o); ds[i]=ld64(o); ds[i+1]=ld64(o+8); }
}

// ===========================================================================
//  OPTIMIZED DEVICE PATH: T-table AES (replaces the byte-serial AES on GPU)
//  Produces identical AES output (verified via the golden vector), but with
//  4 table lookups + XORs per column per round instead of byte-wise MixColumns.
// ===========================================================================
#ifdef __CUDACC__
// AES T-tables live in SHARED memory (per block) - NOT constant: AES lookups are
// data-dependent, and constant memory serializes divergent addresses across a warp
// (measured ~30x slowdown). Constant is used only to seed the shared copy + Rcon.
__constant__ u32 kTe0[256], kTe1[256], kTe2[256], kTe3[256];
__constant__ u8  kS[256];
__constant__ u32 kRcon[10];

static void aes_tt_init(){
    const u8* S=aes_sbox();
    u32 Te0[256],Te1[256],Te2[256],Te3[256];
    for(int x=0;x<256;x++){
        u8 s=S[x]; u8 s2=(u8)((s<<1)^((s>>7)*0x1b)); u8 s3=(u8)(s2^s);
        u32 t=((u32)s2<<24)|((u32)s<<16)|((u32)s<<8)|(u32)s3;
        Te0[x]=t; Te1[x]=(t>>8)|(t<<24); Te2[x]=(t>>16)|(t<<16); Te3[x]=(t>>24)|(t<<8);
    }
    u32 rcon[10]={0x01000000u,0x02000000u,0x04000000u,0x08000000u,0x10000000u,
                  0x20000000u,0x40000000u,0x80000000u,0x1b000000u,0x36000000u};
    cudaMemcpyToSymbol(kTe0,Te0,sizeof Te0); cudaMemcpyToSymbol(kTe1,Te1,sizeof Te1);
    cudaMemcpyToSymbol(kTe2,Te2,sizeof Te2); cudaMemcpyToSymbol(kTe3,Te3,sizeof Te3);
    cudaMemcpyToSymbol(kS,S,256); cudaMemcpyToSymbol(kRcon,rcon,sizeof rcon);
}

// table pointers (into shared memory at run time)
struct AesTbl { const u32 *Te0,*Te1,*Te2,*Te3; const u8* S; };

__device__ static void aesTT_expand(const AesTbl* T,const u8 key[16],u32 w[44]){
    for(int i=0;i<4;i++) w[i]=((u32)key[4*i]<<24)|((u32)key[4*i+1]<<16)|((u32)key[4*i+2]<<8)|(u32)key[4*i+3];
    for(int i=4;i<44;i++){
        u32 t=w[i-1];
        if((i&3)==0){
            t=(t<<8)|(t>>24);
            t=((u32)T->S[(t>>24)&0xff]<<24)|((u32)T->S[(t>>16)&0xff]<<16)|((u32)T->S[(t>>8)&0xff]<<8)|(u32)T->S[t&0xff];
            t^=kRcon[i/4-1];
        }
        w[i]=w[i-4]^t;
    }
}
__device__ static void aesTT_enc(const AesTbl* T,const u32 w[44],const u8 in[16],u8 out[16]){
    u32 e0=((u32)in[0]<<24)|((u32)in[1]<<16)|((u32)in[2]<<8)|in[3];
    u32 e1=((u32)in[4]<<24)|((u32)in[5]<<16)|((u32)in[6]<<8)|in[7];
    u32 e2=((u32)in[8]<<24)|((u32)in[9]<<16)|((u32)in[10]<<8)|in[11];
    u32 e3=((u32)in[12]<<24)|((u32)in[13]<<16)|((u32)in[14]<<8)|in[15];
    e0^=w[0];e1^=w[1];e2^=w[2];e3^=w[3];
    u32 t0,t1,t2,t3;
    for(int r=1;r<10;r++){
        t0=T->Te0[e0>>24]^T->Te1[(e1>>16)&0xff]^T->Te2[(e2>>8)&0xff]^T->Te3[e3&0xff]^w[4*r+0];
        t1=T->Te0[e1>>24]^T->Te1[(e2>>16)&0xff]^T->Te2[(e3>>8)&0xff]^T->Te3[e0&0xff]^w[4*r+1];
        t2=T->Te0[e2>>24]^T->Te1[(e3>>16)&0xff]^T->Te2[(e0>>8)&0xff]^T->Te3[e1&0xff]^w[4*r+2];
        t3=T->Te0[e3>>24]^T->Te1[(e0>>16)&0xff]^T->Te2[(e1>>8)&0xff]^T->Te3[e2&0xff]^w[4*r+3];
        e0=t0;e1=t1;e2=t2;e3=t3;
    }
    t0=((u32)T->S[e0>>24]<<24)|((u32)T->S[(e1>>16)&0xff]<<16)|((u32)T->S[(e2>>8)&0xff]<<8)|(u32)T->S[e3&0xff]; t0^=w[40];
    t1=((u32)T->S[e1>>24]<<24)|((u32)T->S[(e2>>16)&0xff]<<16)|((u32)T->S[(e3>>8)&0xff]<<8)|(u32)T->S[e0&0xff]; t1^=w[41];
    t2=((u32)T->S[e2>>24]<<24)|((u32)T->S[(e3>>16)&0xff]<<16)|((u32)T->S[(e0>>8)&0xff]<<8)|(u32)T->S[e1&0xff]; t2^=w[42];
    t3=((u32)T->S[e3>>24]<<24)|((u32)T->S[(e0>>16)&0xff]<<16)|((u32)T->S[(e1>>8)&0xff]<<8)|(u32)T->S[e2&0xff]; t3^=w[43];
    out[0]=t0>>24;out[1]=t0>>16;out[2]=t0>>8;out[3]=t0;
    out[4]=t1>>24;out[5]=t1>>16;out[6]=t1>>8;out[7]=t1;
    out[8]=t2>>24;out[9]=t2>>16;out[10]=t2>>8;out[11]=t2;
    out[12]=t3>>24;out[13]=t3>>16;out[14]=t3>>8;out[15]=t3;
}

// Device hash using shared-memory T-table AES (same result as nm_hash).
__device__ static void nm_hash_dev(const Params* p,const u8* header,int headerLen,u64 height,
        u64* scratch,Instr* prog,u8* taken,const u64* dataset,u8 out32[32],const AesTbl* T){
    u8 sbuf[8+256]; for(int i=0;i<8;i++) sbuf[i]="nm-seed|"[i]; for(int i=0;i<headerLen;i++) sbuf[8+i]=header[i];
    u8 seed[32]; sha256(sbuf,8+headerLen,seed);
    bool useDS=height>=DATASET_HEIGHT;
    { u8 kb[33]; for(int i=0;i<32;i++) kb[i]=seed[i]; kb[32]=0x53;
      u8 key[32]; sha256(kb,33,key); u32 w[44]; aesTT_expand(T,key,w);
      u8 ctr[16]; for(int i=0;i<16;i++) ctr[i]=key[16+i]; u8 buf[16],o[16];
      for(u32 i=0;i<SCRATCH_WORDS;i+=2){ st64(buf,(u64)i); for(int k=0;k<8;k++) buf[8+k]=ctr[8+k];
        aesTT_enc(T,w,buf,o); scratch[i]=ld64(o); scratch[i+1]=ld64(o+8); } }
    { u8 kb[33]; for(int i=0;i<32;i++) kb[i]=seed[i]; kb[32]=0x50;
      u8 key[32]; sha256(kb,33,key); u32 w[44]; aesTT_expand(T,key,w);
      u8 in[16]; for(int i=0;i<16;i++) in[i]=key[16+i]; u8 o[16];
      int need=p->ProgSize*8, have=0; u8 stream[MAXPROG*8];
      while(have<need){ aesTT_enc(T,w,in,o); for(int k=0;k<16;k++) stream[have+k]=o[k]; have+=16;
        for(int k=0;k<16;k++) in[k]=o[k]; st64(in, ld64(in)+1); }
      for(int i=0;i<p->ProgSize;i++){ const u8* b=stream+i*8; prog[i].op=p->OpTable[b[0]]; prog[i].dst=b[1]; prog[i].src=b[2]; prog[i].imm=ld32(b+4); } }
    u64 r[16]; double f[8];
    for(int i=0;i<4;i++) r[i]=ld64(seed+i*8);
    for(int i=4;i<16;i++) r[i]=scratch[i]^p->RotSalt;
    for(int i=0;i<8;i++) f[i]=normFloat(scratch[16+i]);
    u32 aesW[44]; aesTT_expand(T,p->AesKey,aesW);
    for(int loop=0;loop<p->Loops;loop++){
        for(int i=0;i<p->ProgSize;i++) taken[i]=0;
        int pc=0;
        while(pc<p->ProgSize){
            Instr ins=prog[pc]; int d=ins.dst&15, s=ins.src&15;
            switch(ins.op){
            case opIADD: r[d]+=r[s]+(u64)ins.imm; break;
            case opIMUL: r[d]*=r[s]|1ULL; break;
            case opIMULH: r[d]=mulhi64(r[d],r[s])^(u64)ins.imm; break;
            case opIXOR: r[d]^=r[s]+p->RotSalt; break;
            case opIROTR:{ u64 n=(r[s]^(u64)ins.imm)&63; r[d]= n? (r[d]>>n)|(r[d]<<(64-n)) : r[d]; } break;
            case opINEG: r[d]=~r[d]+(u64)ins.imm; break;
            case opFADD: f[d&7]=f[d&7]+f[s&7]; break;
            case opFMUL: f[d&7]=f[d&7]*f[s&7]; break;
            case opFDIV: f[d&7]=f[d&7]/normFloat(f2b(f[s&7])); break;
            case opFSQRT:{ double v=f[d&7]; v=v<0?-v:v; f[d&7]=sqrt(v); } break;
            case opLOAD:{ u64 a=(r[s]+(u64)ins.imm)&SCRATCH_MASK; r[d]^=scratch[a>>3]; } break;
            case opSTORE:{ u64 a=(r[d]+(u64)ins.imm)&SCRATCH_MASK; scratch[a>>3]^=r[s]+(u64)loop; } break;
            case opCBRANCH: if(((r[d]+(u64)ins.imm)&p->BranchMask)==0 && taken[pc]<8){ taken[pc]++; int back=(int)(ins.imm%31)+1; pc-=back; if(pc<0) pc=0; continue; } break;
            case opAESR:{ u64 a=(r[s]+(u64)ins.imm)&SCRATCH_MASK&~(u64)15; u64 wd=a>>3;
                u8 ai[16],ao[16]; st64(ai,scratch[wd]); st64(ai+8,scratch[wd+1]);
                aesTT_enc(T,aesW,ai,ao); scratch[wd]=ld64(ao); scratch[wd+1]=ld64(ao+8); r[d]^=scratch[wd]; } break;
            case opXDOM: if((ins.imm&1)==0) r[d]^=f2b(f[s&7]); else f[d&7]=f[d&7]*normFloat(r[s]); break;
            }
            if(ins.op>=opFADD && ins.op<=opFSQRT){ double v=f[d&7]; double av=v<0?-v:v;
                if((v!=v)||(av>1.7976931348623157e308)||(v==0.0)) f[d&7]=normFloat(r[d]|1ULL); }
            pc++;
        }
        if(useDS){ u64 addr=(r[1]^p->RotSalt)&DATASET_MASK;
            for(int k=0;k<DATASET_READS;k++){ u64 v=dataset[addr>>3]; r[k&15]^=v; addr=(v+r[(k+1)&15]+(u64)loop)&DATASET_MASK; } }
        u64 base=((r[0]^((u64)loop*0x9E3779B97F4A7C15ULL))&SCRATCH_MASK)>>3;
        for(int i=0;i<16;i++) scratch[(base+(u64)i)%SCRATCH_WORDS]^=r[i];
        for(int i=0;i<8;i++) r[i+8]^=f2b(f[i]);
    }
    u64 fold[8]={0,0,0,0,0,0,0,0};
    for(u32 i=0;i<SCRATCH_WORDS;i+=8){ fold[0]^=scratch[i];fold[1]^=scratch[i+1];fold[2]^=scratch[i+2];fold[3]^=scratch[i+3];
        fold[4]^=scratch[i+4];fold[5]^=scratch[i+5];fold[6]^=scratch[i+6];fold[7]^=scratch[i+7]; }
    u8 ob[4+32+16*8+8*8+8*8]; int n=0; for(int i=0;i<4;i++) ob[i]="NMv1"[i]; n=4;
    for(int i=0;i<32;i++) ob[n++]=seed[i];
    for(int i=0;i<16;i++){ st64(ob+n,r[i]); n+=8; }
    for(int i=0;i<8;i++){ st64(ob+n,f2b(f[i])); n+=8; }
    for(int i=0;i<8;i++){ st64(ob+n,fold[i]); n+=8; }
    sha256(ob,n,out32);
}

// Load the AES tables into a block's shared memory and return a ready AesTbl.
// Call from every kernel that uses nm_hash_dev (then __syncthreads()).
#define NM_SHARED_AES(Tname) \
    __shared__ u32 _sTe0[256],_sTe1[256],_sTe2[256],_sTe3[256]; __shared__ u8 _sS[256]; \
    for(int _i=threadIdx.x;_i<256;_i+=blockDim.x){ _sTe0[_i]=kTe0[_i];_sTe1[_i]=kTe1[_i];_sTe2[_i]=kTe2[_i];_sTe3[_i]=kTe3[_i];_sS[_i]=kS[_i]; } \
    __syncthreads(); \
    AesTbl Tname{_sTe0,_sTe1,_sTe2,_sTe3,_sS};
#endif // __CUDACC__

#endif // NM_CORE_CUH
