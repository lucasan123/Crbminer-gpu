// bench_cpu.cpp - verify the AES-NI NeuroMorph core (golden vector) and benchmark.
//   bench_cpu.exe [threads] [seconds]
#include "nm_cpu.h"
#include <thread>
#include <atomic>
#include <vector>
#include <chrono>

static const char* GOLDEN="9748a3aa3d3b7c331585171b42297234830be0ec90e1ecd4425717f631c00aa7";
static void hex32(const u8* b,char* s){ const char* H="0123456789abcdef"; for(int i=0;i<32;i++){s[i*2]=H[b[i]>>4];s[i*2+1]=H[b[i]&15];} s[64]=0; }

int main(int argc,char** argv){
    int threads = argc>1?atoi(argv[1]):std::thread::hardware_concurrency();
    int secs    = argc>2?atoi(argv[2]):15;
    if(threads<1) threads=1;

    Params p; u8 es[32]; epochSeed0(es); deriveParams(es,32,&p);
    printf("epoch-0: ProgSize=%d Loops=%d (expect 640/36)\n",p.ProgSize,p.Loops);

    // ---- correctness: golden vector (height 0, no dataset) ----
    {
        u8 header[124]; for(int i=0;i<124;i++) header[i]=(u8)((i*7)&0xff);
        u64* scratch=(u64*)malloc(SCRATCH_BYTES); Instr* prog=(Instr*)malloc(sizeof(Instr)*MAXPROG); u8* taken=(u8*)malloc(MAXPROG);
        u8 out[32]; nm_hash_cpu(&p,header,124,0,scratch,prog,taken,nullptr,out);
        char s[65]; hex32(out,s);
        printf("AES-NI hash: %s [%s]\n",s,strcmp(s,GOLDEN)==0?"MATCH":"*** MISMATCH ***");
        if(strcmp(s,GOLDEN)!=0){ printf("ABORT: not consensus-valid\n"); return 1; }
        free(scratch);free(prog);free(taken);
    }

    // ---- dataset (shared) ----
    printf("Generating 64 MiB dataset (AES-NI)...\n");
    u64* dataset=(u64*)nm_alloc(DATASET_BYTES); genDataset_ni(p.DatasetKey,dataset);
    printf("Large pages: %s\n", nm_lp_state==1?"YES (huge pages active)":"NO (4KB pages - grant 'Lock pages in memory' for more speed)");

    // ---- correctness: DATASET path (height>=240) vs the Go reference value ----
    {
        u8 header[124]; for(int i=0;i<124;i++) header[i]=(u8)((i*7)&0xff);
        u64* sc=(u64*)nm_alloc(SCRATCH_BYTES); Instr* pr=(Instr*)malloc(sizeof(Instr)*MAXPROG); u8* tk=(u8*)malloc(MAXPROG);
        u8 out[32]; nm_hash_cpu(&p,header,124,DATASET_HEIGHT,sc,pr,tk,dataset,out);
        char s[65]; hex32(out,s);
        const char* WANT_DS="5fba04bf23548315d87fd6a13fee6abda59c411bc47e04c4ee91f2f831ec0f2e";
        printf("dataset-path hash: %s [%s]\n",s,strcmp(s,WANT_DS)==0?"MATCH":"*** MISMATCH ***");
        if(strcmp(s,WANT_DS)!=0){ printf("ABORT: dataset path not consensus-valid\n"); return 1; }
        nm_free(sc); free(pr); free(tk);
    }

    // ---- benchmark (dataset ON) ----
    std::atomic<uint64_t> total{0};
    std::atomic<int> ready{0};
    std::atomic<bool> go{false}, stop{false};
    std::vector<std::thread> ts;
    for(int t=0;t<threads;t++){
        ts.emplace_back([&,t]{
            u64* scratch=(u64*)nm_alloc(SCRATCH_BYTES);
            Instr* prog=(Instr*)malloc(sizeof(Instr)*MAXPROG); u8* taken=(u8*)malloc(MAXPROG);
            u8 header[124]; for(int i=0;i<124;i++) header[i]=(u8)((t*7+i)&0xff);
            u8 out[32]; u64 n=0, ctr=(u64)t<<40;
            // allocate + one warm-up hash BEFORE timing, then wait at the barrier
            ctr++; for(int b=0;b<6;b++) header[116+b]=(u8)(ctr>>(8*b));
            nm_hash_cpu(&p,header,124,DATASET_HEIGHT,scratch,prog,taken,dataset,out);
            ready.fetch_add(1,std::memory_order_relaxed);
            while(!go.load(std::memory_order_acquire)) std::this_thread::yield();
            while(!stop.load(std::memory_order_relaxed)){
                ctr++;
                for(int b=0;b<6;b++) header[116+b]=(u8)(ctr>>(8*b));
                nm_hash_cpu(&p,header,124,DATASET_HEIGHT,scratch,prog,taken,dataset,out);
                n++;
            }
            total.fetch_add(n,std::memory_order_relaxed);
            nm_free(scratch); free(prog); free(taken);
        });
    }
    while(ready.load()<threads) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    printf("All %d threads ready (alloc+warmup done). Measuring %d s of steady state...\n",threads,secs);
    auto t0=std::chrono::steady_clock::now();
    go.store(true,std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::seconds(secs));
    stop.store(true);
    for(auto& th:ts) th.join();
    double el=std::chrono::duration<double>(std::chrono::steady_clock::now()-t0).count();
    double hs=total.load()/el;
    printf("------------------------------------------------------------\n");
    printf(" threads=%d  time=%.1fs  hashes=%llu\n",threads,el,(unsigned long long)total.load());
    printf(" HASHRATE: %.0f H/s  (%.1f H/s/thread)\n",hs,hs/threads);
    printf("------------------------------------------------------------\n");
    return 0;
}
