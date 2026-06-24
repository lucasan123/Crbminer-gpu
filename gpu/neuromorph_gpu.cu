// neuromorph_gpu.cu - faithful CUDA port of NeuroMorph + benchmark.
//   1) HOST self-test vs the pinned golden vector (proves the port is correct).
//   2) GPU self-test (1 thread) vs the same golden vector.
//   3) GPU benchmark (dataset ON) -> H/s, to test the "GPU-hostile" claim.
//
// Build:  build.bat        Run:  neuromorph_gpu.exe <threads> <iters> <device>
#include "nm_core.cuh"

// AES_MODE: 0=byte-serial (default), 1=T-table in shared mem, 2=T-table in constant mem
#ifndef AES_MODE
#define AES_MODE 0
#endif

__global__ void k_hash_once(const Params* p,const u8* header,int hlen,u64 height,
                            u64* scratch,Instr* prog,u8* taken,const u64* dataset,u8* out){
#if AES_MODE==1
    NM_SHARED_AES(T); nm_hash_dev(p,header,hlen,height,scratch,prog,taken,dataset,out,&T);
#elif AES_MODE==2
    AesTbl T{kTe0,kTe1,kTe2,kTe3,kS}; nm_hash_dev(p,header,hlen,height,scratch,prog,taken,dataset,out,&T);
#else
    nm_hash(p,header,hlen,height,scratch,prog,taken,dataset,out);
#endif
}
__global__ void k_bench(const Params* p,u64 height,u64* scratchAll,Instr* progAll,u8* takenAll,
                        const u64* dataset,int iters,u64* hashOut){
#if AES_MODE==1
    NM_SHARED_AES(T);
#elif AES_MODE==2
    AesTbl T{kTe0,kTe1,kTe2,kTe3,kS};
#endif
    int t=blockIdx.x*blockDim.x+threadIdx.x;
    u64* scratch = scratchAll + (size_t)t*SCRATCH_WORDS;
    Instr* prog  = progAll + (size_t)t*MAXPROG;
    u8* taken    = takenAll + (size_t)t*MAXPROG;
    u8 header[124];
    for(int i=0;i<124;i++) header[i]=(u8)((t*7+i)&0xff);
    u8 out[32]; u64 sink=0;
    for(int it=0; it<iters; it++){
        header[116]=(u8)it; header[117]=(u8)(it>>8); header[118]=(u8)(t); header[119]=(u8)(t>>8);
#if AES_MODE==0
        nm_hash(p,header,124,height,scratch,prog,taken,dataset,out);
#else
        nm_hash_dev(p,header,124,height,scratch,prog,taken,dataset,out,&T);
#endif
        sink^=ld64(out);
    }
    hashOut[t]=sink;
}

#define CK(x) do{ cudaError_t e=(x); if(e!=cudaSuccess){ printf("CUDA error %s @ %d: %s\n",#x,__LINE__,cudaGetErrorString(e)); exit(1);} }while(0)
static void hex32(const u8* b,char* s){ const char* H="0123456789abcdef"; for(int i=0;i<32;i++){ s[i*2]=H[b[i]>>4]; s[i*2+1]=H[b[i]&15]; } s[64]=0; }
static const char* GOLDEN="9748a3aa3d3b7c331585171b42297234830be0ec90e1ecd4425717f631c00aa7";

int main(int argc,char** argv){
    int threads = argc>1?atoi(argv[1]):4608;
    int iters   = argc>2?atoi(argv[2]):4;
    int dev     = argc>3?atoi(argv[3]):0;

    int ndev=0; cudaGetDeviceCount(&ndev);
    printf("CUDA devices: %d | using device %d\n", ndev, dev);
    CK(cudaSetDevice(dev));
#if AES_MODE!=0
    aes_tt_init();   // upload AES tables (shared or constant T-table path)
#endif
    printf("AES_MODE=%d (0=byte-serial,1=tt-shared,2=tt-const)\n", AES_MODE);

    Params hp; u8 es[32]; epochSeed0(es); deriveParams(es,32,&hp);
    printf("epoch-0 params: ProgSize=%d Loops=%d (expect 640/36)\n",hp.ProgSize,hp.Loops);

    // 1) HOST self-test
    {
        u8 header[124]; for(int i=0;i<124;i++) header[i]=(u8)((i*7)&0xff);
        u64* scratch=(u64*)malloc(SCRATCH_BYTES);
        Instr* prog=(Instr*)malloc(sizeof(Instr)*MAXPROG); u8* taken=(u8*)malloc(MAXPROG);
        u8 out[32]; nm_hash(&hp,header,124,0,scratch,prog,taken,nullptr,out);
        char s[65]; hex32(out,s);
        printf("HOST hash: %s [%s]\n",s,strcmp(s,GOLDEN)==0?"MATCH":"*** MISMATCH ***");
        free(scratch);free(prog);free(taken);
    }
    cudaDeviceProp prop; CK(cudaGetDeviceProperties(&prop,dev));
    printf("GPU: %s  SMs=%d  globalMem=%.1f GB  CC=%d.%d\n",prop.name,prop.multiProcessorCount,prop.totalGlobalMem/1e9,prop.major,prop.minor);

    // 2) GPU self-test
    {
        Params* dP; CK(cudaMalloc(&dP,sizeof(Params))); CK(cudaMemcpy(dP,&hp,sizeof(Params),cudaMemcpyHostToDevice));
        u8 header[124]; for(int i=0;i<124;i++) header[i]=(u8)((i*7)&0xff);
        u8* dH; CK(cudaMalloc(&dH,124)); CK(cudaMemcpy(dH,header,124,cudaMemcpyHostToDevice));
        u64* dS; CK(cudaMalloc(&dS,SCRATCH_BYTES));
        Instr* dPr; CK(cudaMalloc(&dPr,sizeof(Instr)*MAXPROG)); u8* dT; CK(cudaMalloc(&dT,MAXPROG));
        u8* dO; CK(cudaMalloc(&dO,32));
        k_hash_once<<<1,1>>>(dP,dH,124,0,dS,dPr,dT,nullptr,dO);
        CK(cudaDeviceSynchronize());
        u8 out[32]; CK(cudaMemcpy(out,dO,32,cudaMemcpyDeviceToHost));
        char s[65]; hex32(out,s);
        printf("GPU  hash: %s [%s]\n",s,strcmp(s,GOLDEN)==0?"MATCH":"*** MISMATCH ***");
        cudaFree(dP);cudaFree(dH);cudaFree(dS);cudaFree(dPr);cudaFree(dT);cudaFree(dO);
    }

    // 3) GPU benchmark (dataset ON)
    {
        printf("\nGenerating 64 MiB dataset on host...\n");
        u64* ds=(u64*)malloc(DATASET_BYTES); genDatasetHost(hp.DatasetKey,ds);
        u64* dDs; CK(cudaMalloc(&dDs,DATASET_BYTES)); CK(cudaMemcpy(dDs,ds,DATASET_BYTES,cudaMemcpyHostToDevice));
        size_t scratchBytes=(size_t)threads*SCRATCH_BYTES;
        printf("Per-thread scratch: %d threads x 2 MiB = %.2f GB\n",threads,scratchBytes/1e9);
        Params* dP; CK(cudaMalloc(&dP,sizeof(Params))); CK(cudaMemcpy(dP,&hp,sizeof(Params),cudaMemcpyHostToDevice));
        u64* dS; CK(cudaMalloc(&dS,scratchBytes));
        Instr* dPr; CK(cudaMalloc(&dPr,(size_t)threads*MAXPROG*sizeof(Instr)));
        u8* dT; CK(cudaMalloc(&dT,(size_t)threads*MAXPROG));
        u64* dHo; CK(cudaMalloc(&dHo,(size_t)threads*8));
        int tpb=64, blocks=(threads+tpb-1)/tpb;
        k_bench<<<blocks,tpb>>>(dP,DATASET_HEIGHT,dS,dPr,dT,dDs,1,dHo); CK(cudaDeviceSynchronize());
        cudaEvent_t a,b; CK(cudaEventCreate(&a)); CK(cudaEventCreate(&b));
        CK(cudaEventRecord(a));
        k_bench<<<blocks,tpb>>>(dP,DATASET_HEIGHT,dS,dPr,dT,dDs,iters,dHo);
        CK(cudaEventRecord(b)); CK(cudaEventSynchronize(b));
        float ms=0; CK(cudaEventElapsedTime(&ms,a,b));
        double totalHashes=(double)threads*iters, hs=totalHashes/(ms/1000.0);
        printf("\n--- GPU BENCHMARK (dataset ON) ---\n");
        printf("threads=%d iters/thread=%d total=%.0f time=%.1f ms\n",threads,iters,totalHashes,ms);
        printf("GPU HASHRATE: %.0f H/s\n",hs);
        free(ds);
    }
    return 0;
}
