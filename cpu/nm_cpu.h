// nm_cpu.h - AES-NI optimized NeuroMorph hash for x86-64 CPUs (Windows/MSVC or clang).
//
// Same algorithm as the upstream amd64 consensus hash; verified bit-identical via
// the golden vector. The win vs the Go reference: fillScratch (131072 AES blocks
// per hash, ~92% of the cost) is done with AES-NI, 8 independent blocks
// interleaved to hide aesenc latency, instead of one block at a time through an
// interface. genProgram / AESR / dataset gen also use AES-NI.
//
// Build with IEEE doubles, NO FMA contraction (MSVC /fp:precise default is fine;
// clang: -ffp-contract=off), so float results match the amd64 consensus.
#ifndef NM_CPU_H
#define NM_CPU_H

#include <cstdint>
#include <cstring>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <immintrin.h>   // AES-NI + SSE/AVX
#if defined(_MSC_VER)
#include <intrin.h>
#endif

// ---- large/huge page allocator (cuts TLB misses on the 64 MiB dataset) ----
static int nm_lp_state = -1; // -1 unknown, 0 normal pages, 1 large pages
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif
static bool nm_enable_lock_priv(){
    HANDLE tok; if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&tok)) return false;
    TOKEN_PRIVILEGES tp; tp.PrivilegeCount=1; tp.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;
    bool ok=false;
    if(LookupPrivilegeValue(NULL,SE_LOCK_MEMORY_NAME,&tp.Privileges[0].Luid)){
        AdjustTokenPrivileges(tok,FALSE,&tp,sizeof(tp),NULL,NULL);
        ok = (GetLastError()==ERROR_SUCCESS);
    }
    CloseHandle(tok); return ok;
}
static void* nm_alloc(size_t sz){
    static bool tried=false, priv=false;
    if(!tried){ priv=nm_enable_lock_priv(); tried=true; }
    if(priv){
        SIZE_T lp=GetLargePageMinimum();
        if(lp){ size_t r=((sz+lp-1)/lp)*lp;
            void* p=VirtualAlloc(NULL,r,MEM_RESERVE|MEM_COMMIT|MEM_LARGE_PAGES,PAGE_READWRITE);
            if(p){ nm_lp_state=1; return p; } }
    }
    nm_lp_state=0;
    return VirtualAlloc(NULL,sz,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
}
static void nm_free(void* p){ if(p) VirtualFree(p,0,MEM_RELEASE); }
#else
#include <sys/mman.h>
#include <unistd.h>
static void* nm_alloc(size_t sz){
#ifdef MAP_HUGETLB
    void* p=mmap(NULL,sz,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_HUGETLB,-1,0);
    if(p!=MAP_FAILED){ nm_lp_state=1; return p; }
#endif
    void* q=mmap(NULL,sz,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(q!=MAP_FAILED){ nm_lp_state=0;
#ifdef MADV_HUGEPAGE
        madvise(q,sz,MADV_HUGEPAGE); // transparent huge pages where available
#endif
        return q; }
    nm_lp_state=0; return malloc(sz);
}
static void nm_free(void*){ /* leak-on-exit ok for a miner; pages freed by OS */ }
#endif

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;

static const u32 SCRATCH_BYTES = (2u<<20);
static const u32 SCRATCH_WORDS = SCRATCH_BYTES/8;
static const u64 SCRATCH_MASK  = (u64)(SCRATCH_BYTES-8);
static const u32 DATASET_BYTES = (64u<<20);
static const u32 DATASET_WORDS = DATASET_BYTES/8;
static const u64 DATASET_MASK  = (u64)(DATASET_BYTES-8);
static const int DATASET_READS = 64;
static const u64 DATASET_HEIGHT = 240;
static const int NUMOPS = 15;
static const int MAXPROG = 768;

enum { opIADD,opIMUL,opIMULH,opIXOR,opIROTR,opINEG,opFADD,opFMUL,opFDIV,opFSQRT,
       opLOAD,opSTORE,opCBRANCH,opAESR,opXDOM };

struct Params { int ProgSize; int Loops; u64 BranchMask; u64 RotSalt; u8 OpTable[256]; u8 AesKey[16]; u8 DatasetKey[16]; };
struct Instr { u8 op,dst,src; u32 imm; };

static inline u64 mulhi64(u64 a,u64 b){
#if defined(_MSC_VER)
    return __umulh(a,b);
#else
    return (u64)(((unsigned __int128)a*(unsigned __int128)b)>>64);
#endif
}
static inline u64 ld64(const u8* p){ u64 v; memcpy(&v,p,8); return v; }              // x86 is LE
static inline void st64(u8* p,u64 v){ memcpy(p,&v,8); }
static inline u32 ld32(const u8* p){ u32 v; memcpy(&v,p,4); return v; }
static inline double normFloat(u64 x){ u64 b=(0x3FFULL<<52)|(x&0x000FFFFFFFFFFFFFULL); double d; memcpy(&d,&b,8); return d; }
static inline u64 f2b(double d){ u64 v; memcpy(&v,&d,8); return v; }

// ----------------------------- SHA-256 (software, not hot) -----------------
static inline u32 ror32(u32 x,int n){return (x>>n)|(x<<(32-n));}
static void sha256(const u8* msg,size_t len,u8 out[32]){
    static const u32 K[64]={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    u32 h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    auto comp=[&](const u8* p){
        u32 w[64];
        for(int t=0;t<16;t++) w[t]=(p[t*4]<<24)|(p[t*4+1]<<16)|(p[t*4+2]<<8)|p[t*4+3];
        for(int t=16;t<64;t++){ u32 s0=ror32(w[t-15],7)^ror32(w[t-15],18)^(w[t-15]>>3);
            u32 s1=ror32(w[t-2],17)^ror32(w[t-2],19)^(w[t-2]>>10); w[t]=w[t-16]+s0+w[t-7]+s1; }
        u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int t=0;t<64;t++){ u32 S1=ror32(e,6)^ror32(e,11)^ror32(e,25); u32 ch=(e&f)^((~e)&g);
            u32 t1=hh+S1+ch+K[t]+w[t]; u32 S0=ror32(a,2)^ror32(a,13)^ror32(a,22); u32 mj=(a&b)^(a&c)^(b&c);
            u32 t2=S0+mj; hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2; }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    };
    size_t i=0; while(len-i>=64){ comp(msg+i); i+=64; }
    u8 tmp[128]; size_t rem=len-i; for(size_t k=0;k<rem;k++) tmp[k]=msg[i+k];
    tmp[rem]=0x80; size_t pl=(rem+1<=56)?64:128; for(size_t k=rem+1;k<pl-8;k++) tmp[k]=0;
    u64 bl=(u64)len*8; for(int b=0;b<8;b++) tmp[pl-1-b]=(u8)(bl>>(8*b));
    comp(tmp); if(pl==128) comp(tmp+64);
    for(int k=0;k<8;k++){ out[k*4]=h[k]>>24; out[k*4+1]=h[k]>>16; out[k*4+2]=h[k]>>8; out[k*4+3]=h[k]; }
}

// ----------------------------- AES-NI --------------------------------------
static inline __m128i aes_assist(__m128i t,__m128i a){
    a=_mm_xor_si128(a,_mm_slli_si128(a,4));
    a=_mm_xor_si128(a,_mm_slli_si128(a,4));
    a=_mm_xor_si128(a,_mm_slli_si128(a,4));
    t=_mm_shuffle_epi32(t,0xff);
    return _mm_xor_si128(a,t);
}
static void aes128_expand_ni(const u8 key[16], __m128i rk[11]){
    rk[0]=_mm_loadu_si128((const __m128i*)key);
    rk[1]=aes_assist(_mm_aeskeygenassist_si128(rk[0],0x01),rk[0]);
    rk[2]=aes_assist(_mm_aeskeygenassist_si128(rk[1],0x02),rk[1]);
    rk[3]=aes_assist(_mm_aeskeygenassist_si128(rk[2],0x04),rk[2]);
    rk[4]=aes_assist(_mm_aeskeygenassist_si128(rk[3],0x08),rk[3]);
    rk[5]=aes_assist(_mm_aeskeygenassist_si128(rk[4],0x10),rk[4]);
    rk[6]=aes_assist(_mm_aeskeygenassist_si128(rk[5],0x20),rk[5]);
    rk[7]=aes_assist(_mm_aeskeygenassist_si128(rk[6],0x40),rk[6]);
    rk[8]=aes_assist(_mm_aeskeygenassist_si128(rk[7],0x80),rk[7]);
    rk[9]=aes_assist(_mm_aeskeygenassist_si128(rk[8],0x1b),rk[8]);
    rk[10]=aes_assist(_mm_aeskeygenassist_si128(rk[9],0x36),rk[9]);
}
static inline __m128i aes_enc1(const __m128i rk[11], __m128i x){
    x=_mm_xor_si128(x,rk[0]);
    x=_mm_aesenc_si128(x,rk[1]); x=_mm_aesenc_si128(x,rk[2]); x=_mm_aesenc_si128(x,rk[3]);
    x=_mm_aesenc_si128(x,rk[4]); x=_mm_aesenc_si128(x,rk[5]); x=_mm_aesenc_si128(x,rk[6]);
    x=_mm_aesenc_si128(x,rk[7]); x=_mm_aesenc_si128(x,rk[8]); x=_mm_aesenc_si128(x,rk[9]);
    return _mm_aesenclast_si128(x,rk[10]);
}

// fill the 2 MiB scratchpad: AES-ECB of counter blocks (low8=word index, high8=ctrHi),
// 8 independent blocks interleaved to saturate the AES units.
static void fillScratch_ni(const u8 seed[32], u64* scratch){
    u8 kb[33]; memcpy(kb,seed,32); kb[32]=0x53;
    u8 key[32]; sha256(kb,33,key);
    __m128i rk[11]; aes128_expand_ni(key,rk);
    u64 ctrHi=ld64(key+16+8); // bytes key[24:32] -> high 8 bytes of the counter block
    for(u32 i=0;i<SCRATCH_WORDS;i+=16){
        __m128i b0=_mm_set_epi64x((long long)ctrHi,(long long)(u64)(i+0));
        __m128i b1=_mm_set_epi64x((long long)ctrHi,(long long)(u64)(i+2));
        __m128i b2=_mm_set_epi64x((long long)ctrHi,(long long)(u64)(i+4));
        __m128i b3=_mm_set_epi64x((long long)ctrHi,(long long)(u64)(i+6));
        __m128i b4=_mm_set_epi64x((long long)ctrHi,(long long)(u64)(i+8));
        __m128i b5=_mm_set_epi64x((long long)ctrHi,(long long)(u64)(i+10));
        __m128i b6=_mm_set_epi64x((long long)ctrHi,(long long)(u64)(i+12));
        __m128i b7=_mm_set_epi64x((long long)ctrHi,(long long)(u64)(i+14));
        b0=_mm_xor_si128(b0,rk[0]); b1=_mm_xor_si128(b1,rk[0]); b2=_mm_xor_si128(b2,rk[0]); b3=_mm_xor_si128(b3,rk[0]);
        b4=_mm_xor_si128(b4,rk[0]); b5=_mm_xor_si128(b5,rk[0]); b6=_mm_xor_si128(b6,rk[0]); b7=_mm_xor_si128(b7,rk[0]);
        for(int r=1;r<10;r++){
            b0=_mm_aesenc_si128(b0,rk[r]); b1=_mm_aesenc_si128(b1,rk[r]); b2=_mm_aesenc_si128(b2,rk[r]); b3=_mm_aesenc_si128(b3,rk[r]);
            b4=_mm_aesenc_si128(b4,rk[r]); b5=_mm_aesenc_si128(b5,rk[r]); b6=_mm_aesenc_si128(b6,rk[r]); b7=_mm_aesenc_si128(b7,rk[r]);
        }
        b0=_mm_aesenclast_si128(b0,rk[10]); b1=_mm_aesenclast_si128(b1,rk[10]); b2=_mm_aesenclast_si128(b2,rk[10]); b3=_mm_aesenclast_si128(b3,rk[10]);
        b4=_mm_aesenclast_si128(b4,rk[10]); b5=_mm_aesenclast_si128(b5,rk[10]); b6=_mm_aesenclast_si128(b6,rk[10]); b7=_mm_aesenclast_si128(b7,rk[10]);
        _mm_storeu_si128((__m128i*)&scratch[i+0],b0);  _mm_storeu_si128((__m128i*)&scratch[i+2],b1);
        _mm_storeu_si128((__m128i*)&scratch[i+4],b2);  _mm_storeu_si128((__m128i*)&scratch[i+6],b3);
        _mm_storeu_si128((__m128i*)&scratch[i+8],b4);  _mm_storeu_si128((__m128i*)&scratch[i+10],b5);
        _mm_storeu_si128((__m128i*)&scratch[i+12],b6); _mm_storeu_si128((__m128i*)&scratch[i+14],b7);
    }
}

// generate the per-nonce program (chained AES, sequential -> single block).
static void genProgram_ni(const u8 seed[32], const Params* p, Instr* prog){
    u8 kb[33]; memcpy(kb,seed,32); kb[32]=0x50;
    u8 key[32]; sha256(kb,33,key);
    __m128i rk[11]; aes128_expand_ni(key,rk);
    u8 in[16]; memcpy(in,key+16,16);
    u8 stream[MAXPROG*8]; int need=p->ProgSize*8, have=0;
    while(have<need){
        __m128i x=aes_enc1(rk,_mm_loadu_si128((const __m128i*)in));
        _mm_storeu_si128((__m128i*)(stream+have),x);
        have+=16;
        memcpy(in,stream+have-16,16);
        st64(in, ld64(in)+1);
    }
    for(int i=0;i<p->ProgSize;i++){ const u8* b=stream+i*8; prog[i].op=p->OpTable[b[0]]; prog[i].dst=b[1]; prog[i].src=b[2]; prog[i].imm=ld32(b+4); }
}

// ----------------------------- the hash ------------------------------------
static void nm_hash_cpu(const Params* p,const u8* header,int headerLen,u64 height,
                        u64* scratch,Instr* prog,u8* taken,const u64* dataset,u8 out32[32]){
    u8 sbuf[8+256]; memcpy(sbuf,"nm-seed|",8); memcpy(sbuf+8,header,headerLen);
    u8 seed[32]; sha256(sbuf,8+headerLen,seed);
    bool useDS=height>=DATASET_HEIGHT;

    fillScratch_ni(seed,scratch);
    genProgram_ni(seed,p,prog);

    u64 r[16]; double f[8];
    for(int i=0;i<4;i++) r[i]=ld64(seed+i*8);
    for(int i=4;i<16;i++) r[i]=scratch[i]^p->RotSalt;
    for(int i=0;i<8;i++) f[i]=normFloat(scratch[16+i]);
    __m128i aesRK[11]; aes128_expand_ni(p->AesKey,aesRK);

    for(int loop=0;loop<p->Loops;loop++){
        memset(taken,0,p->ProgSize);
        int pc=0;
        while(pc<p->ProgSize){
            const Instr ins=prog[pc];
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
                __m128i x=_mm_loadu_si128((const __m128i*)&scratch[w]);
                x=aes_enc1(aesRK,x);
                _mm_storeu_si128((__m128i*)&scratch[w],x);
                r[d]^=scratch[w];
            } break;
            case opXDOM:
                if((ins.imm&1)==0) r[d]^=f2b(f[s&7]);
                else f[d&7]=f[d&7]*normFloat(r[s]);
                break;
            }
            if(ins.op>=opFADD && ins.op<=opFSQRT){
                double v=f[d&7]; double av=v<0?-v:v;
                if((v!=v)||(av>1.7976931348623157e308)||(v==0.0)) f[d&7]=normFloat(r[d]|1ULL);
            }
            pc++;
        }
        if(useDS){
            u64 addr=(r[1]^p->RotSalt)&DATASET_MASK;
            for(int k=0;k<DATASET_READS;k++){ u64 v=dataset[addr>>3]; r[k&15]^=v; addr=(v+r[(k+1)&15]+(u64)loop)&DATASET_MASK; }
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
    memcpy(ob,"NMv1",4); n=4; memcpy(ob+n,seed,32); n+=32;
    for(int i=0;i<16;i++){ st64(ob+n,r[i]); n+=8; }
    for(int i=0;i<8;i++){ st64(ob+n,f2b(f[i])); n+=8; }
    for(int i=0;i<8;i++){ st64(ob+n,fold[i]); n+=8; }
    sha256(ob,n,out32);
}

// ----------------------------- params / dataset ----------------------------
static void deriveParams(const u8* es,int esl, Params* p){
    u8 buf[64]; memcpy(buf,"nm-params|",10); memcpy(buf+10,es,esl);
    u8 h[32]; sha256(buf,10+esl,h);
    p->ProgSize=384+(int)(((u32)h[0]|((u32)h[1]<<8))%385);
    p->Loops=32+(int)(h[2]%33);
    p->BranchMask=(u64)0xFFull<<(h[3]%24);
    p->RotSalt=ld64(h+4);
    memcpy(p->AesKey,h+12,16);
    memcpy(buf,"nm-dataset|",11); memcpy(buf+11,es,esl);
    u8 dk[32]; sha256(buf,11+esl,dk); memcpy(p->DatasetKey,dk,16);
    memcpy(buf,"nm-weights|",11); memcpy(buf+11,es,esl);
    u8 wh[32]; sha256(buf,11+esl,wh);
    int wts[NUMOPS],tot=0; for(int i=0;i<NUMOPS;i++){ wts[i]=1+(int)(wh[i]%8); tot+=wts[i]; }
    int idx=0; for(int op=0;op<NUMOPS;op++){ int nn=wts[op]*256/tot; if(op==NUMOPS-1) nn=256-idx; for(int j=0;j<nn&&idx<256;j++){ p->OpTable[idx]=(u8)op; idx++; } }
    while(idx<256){ p->OpTable[idx]=(u8)((u32)wh[idx%32]%NUMOPS); idx++; }
}
static void epochSeed0(u8 out[32]){ const char* s="cerebra/neuromorph/v1/epoch0/2026-06-11"; sha256((const u8*)s,strlen(s),out); }

// generate the shared 64 MiB dataset (AES-ECB of index counter), 8-wide.
static void genDataset_ni(const u8 dkey[16], u64* ds){
    __m128i rk[11]; aes128_expand_ni(dkey,rk);
    for(u32 i=0;i<DATASET_WORDS;i+=16){
        __m128i b0=_mm_set_epi64x(0,(long long)(u64)(i+0)),  b1=_mm_set_epi64x(0,(long long)(u64)(i+2));
        __m128i b2=_mm_set_epi64x(0,(long long)(u64)(i+4)),  b3=_mm_set_epi64x(0,(long long)(u64)(i+6));
        __m128i b4=_mm_set_epi64x(0,(long long)(u64)(i+8)),  b5=_mm_set_epi64x(0,(long long)(u64)(i+10));
        __m128i b6=_mm_set_epi64x(0,(long long)(u64)(i+12)), b7=_mm_set_epi64x(0,(long long)(u64)(i+14));
        b0=_mm_xor_si128(b0,rk[0]);b1=_mm_xor_si128(b1,rk[0]);b2=_mm_xor_si128(b2,rk[0]);b3=_mm_xor_si128(b3,rk[0]);
        b4=_mm_xor_si128(b4,rk[0]);b5=_mm_xor_si128(b5,rk[0]);b6=_mm_xor_si128(b6,rk[0]);b7=_mm_xor_si128(b7,rk[0]);
        for(int r=1;r<10;r++){ b0=_mm_aesenc_si128(b0,rk[r]);b1=_mm_aesenc_si128(b1,rk[r]);b2=_mm_aesenc_si128(b2,rk[r]);b3=_mm_aesenc_si128(b3,rk[r]);
            b4=_mm_aesenc_si128(b4,rk[r]);b5=_mm_aesenc_si128(b5,rk[r]);b6=_mm_aesenc_si128(b6,rk[r]);b7=_mm_aesenc_si128(b7,rk[r]); }
        b0=_mm_aesenclast_si128(b0,rk[10]);b1=_mm_aesenclast_si128(b1,rk[10]);b2=_mm_aesenclast_si128(b2,rk[10]);b3=_mm_aesenclast_si128(b3,rk[10]);
        b4=_mm_aesenclast_si128(b4,rk[10]);b5=_mm_aesenclast_si128(b5,rk[10]);b6=_mm_aesenclast_si128(b6,rk[10]);b7=_mm_aesenclast_si128(b7,rk[10]);
        _mm_storeu_si128((__m128i*)&ds[i+0],b0);_mm_storeu_si128((__m128i*)&ds[i+2],b1);_mm_storeu_si128((__m128i*)&ds[i+4],b2);_mm_storeu_si128((__m128i*)&ds[i+6],b3);
        _mm_storeu_si128((__m128i*)&ds[i+8],b4);_mm_storeu_si128((__m128i*)&ds[i+10],b5);_mm_storeu_si128((__m128i*)&ds[i+12],b6);_mm_storeu_si128((__m128i*)&ds[i+14],b7);
    }
}

#endif // NM_CPU_H
