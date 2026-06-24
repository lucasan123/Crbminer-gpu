// crbminer_gpu.cu - multi-GPU pool miner for Cereblix (CRB), NeuroMorph.
//
// One process drives ALL selected GPUs (one window). Hash = the verified
// bit-identical core in nm_core.cuh, AES via shared-memory T-tables.
// Windows only (WinHTTP). Build: build-pool.bat
//
// Usage:
//   crbminer_gpu.exe -addr crb1...                 (all GPUs, pool)
//   crbminer_gpu.exe -addr crb1... -devices 0,1    (pick GPUs)
//   crbminer_gpu.exe -addr crb1... -path /api      (solo, whole 50 CRB - lottery)
//   crbminer_gpu.exe -addr crb1... -dry            (one getwork, print, no mining)
#include "nm_core.cuh"
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>
#include <ctime>
#include <chrono>
#ifdef _WIN32
  #include <windows.h>
  #include <winhttp.h>
  #pragma comment(lib, "winhttp.lib")
#else
  #include <curl/curl.h>   // Linux: build with -lcurl (libcurl4-openssl-dev)
#endif

// --------------------------- tiny HTTPS client ------------------------------
#ifdef _WIN32
static std::wstring widen(const std::string& s){ return std::wstring(s.begin(),s.end()); }
static bool httpReq(const std::string& host,const std::string& path,bool post,const std::string& body,std::string& out){
    out.clear(); bool ok=false;
    HINTERNET hS=WinHttpOpen(L"crbminer-gpu/2.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!hS) return false;
    HINTERNET hC=WinHttpConnect(hS,widen(host).c_str(),INTERNET_DEFAULT_HTTPS_PORT,0);
    if(hC){
        HINTERNET hR=WinHttpOpenRequest(hC,post?L"POST":L"GET",widen(path).c_str(),NULL,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE);
        if(hR){
            LPCWSTR hdr=post?L"Content-Type: application/json\r\n":WINHTTP_NO_ADDITIONAL_HEADERS;
            BOOL sent=WinHttpSendRequest(hR,hdr,post?(DWORD)-1L:0,post?(LPVOID)body.data():WINHTTP_NO_REQUEST_DATA,post?(DWORD)body.size():0,post?(DWORD)body.size():0,0);
            if(sent && WinHttpReceiveResponse(hR,NULL)){
                DWORD av=0; do{ av=0; WinHttpQueryDataAvailable(hR,&av);
                    if(av){ std::string b; b.resize(av); DWORD rd=0; WinHttpReadData(hR,&b[0],av,&rd); out.append(b.data(),rd);} }while(av>0);
                ok=true;
            }
            WinHttpCloseHandle(hR);
        }
        WinHttpCloseHandle(hC);
    }
    WinHttpCloseHandle(hS);
    return ok;
}
#else
static size_t curlWrite(char* p,size_t s,size_t n,void* u){ ((std::string*)u)->append(p,s*n); return s*n; }
static bool httpReq(const std::string& host,const std::string& path,bool post,const std::string& body,std::string& out){
    out.clear(); CURL* cu=curl_easy_init(); if(!cu) return false;
    std::string url="https://"+host+path;
    curl_easy_setopt(cu,CURLOPT_URL,url.c_str());
    curl_easy_setopt(cu,CURLOPT_WRITEFUNCTION,curlWrite);
    curl_easy_setopt(cu,CURLOPT_WRITEDATA,&out);
    curl_easy_setopt(cu,CURLOPT_TIMEOUT,20L);
    struct curl_slist* hd=nullptr;
    if(post){ hd=curl_slist_append(hd,"Content-Type: application/json"); curl_easy_setopt(cu,CURLOPT_HTTPHEADER,hd); curl_easy_setopt(cu,CURLOPT_POSTFIELDS,body.c_str()); }
    CURLcode rc=curl_easy_perform(cu);
    if(hd) curl_slist_free_all(hd);
    curl_easy_cleanup(cu);
    return rc==CURLE_OK;
}
#endif
static std::string jget(const std::string& j,const std::string& key){
    std::string pat="\""+key+"\""; size_t p=j.find(pat); if(p==std::string::npos) return "";
    p=j.find(':',p+pat.size()); if(p==std::string::npos) return ""; p++;
    while(p<j.size()&&(j[p]==' '||j[p]=='\t')) p++;
    if(p<j.size()&&j[p]=='"'){ size_t e=j.find('"',p+1); return j.substr(p+1,e-(p+1)); }
    size_t e=p; while(e<j.size()&&(isdigit((unsigned char)j[e])||j[e]=='-')) e++;
    return j.substr(p,e-p);
}
static u64 jgetu(const std::string& j,const std::string& key){ std::string v=jget(j,key); return v.empty()?0:strtoull(v.c_str(),0,10); }
static int hx(char c){ if(c>='0'&&c<='9')return c-'0'; if(c>='a'&&c<='f')return c-'a'+10; if(c>='A'&&c<='F')return c-'A'+10; return 0; }
static int hexToBytes(const std::string& h,u8* o,int mx){ int n=(int)h.size()/2; if(n>mx)n=mx; for(int i=0;i<n;i++) o[i]=(u8)((hx(h[i*2])<<4)|hx(h[i*2+1])); return n; }
static std::string tstamp(){ time_t t=time(0); char b[16]; struct tm tv;
#ifdef _WIN32
    localtime_s(&tv,&t);
#else
    localtime_r(&t,&tv);
#endif
    strftime(b,sizeof b,"%H:%M:%S",&tv); return std::string(b); }
static double targetDiff(const u8* t){ double v=0; for(int i=0;i<8;i++) v=v*256.0+t[i]; if(v<1) v=1; return 1.8446744073709552e19/v; }

static std::mutex g_log;   // serialize console output across device threads

// --------------------------- search kernel ---------------------------------
__device__ static inline bool hashLEtarget(const u8* h,const u8* t){ for(int i=0;i<32;i++){ if(h[i]<t[i])return true; if(h[i]>t[i])return false; } return true; }
__global__ void k_search(const Params* p,const u8* headerBase,u64 height,const u8* target32,
                         u64 enHi,u64 windowBase,int iters,
                         u64* scratchAll,Instr* progAll,u8* takenAll,const u64* dataset,
                         unsigned long long* found,int* foundCount,int maxFound){
    NM_SHARED_AES(T);   // AES T-tables -> shared memory (fast device AES)
    int t=blockIdx.x*blockDim.x+threadIdx.x;
    u64* scratch=scratchAll+(size_t)t*SCRATCH_WORDS;
    Instr* prog=progAll+(size_t)t*MAXPROG;
    u8* taken=takenAll+(size_t)t*MAXPROG;
    u8 header[124];
    for(int i=0;i<124;i++) header[i]=headerBase[i];
    u8 out[32];
    for(int it=0; it<iters; it++){
        u64 low=(windowBase + (u64)t*(u64)iters + (u64)it) & 0xFFFFFFFFFFFFULL;
        u64 nonce = enHi | low;
        for(int b=0;b<8;b++) header[116+b]=(u8)(nonce>>(8*b));
        nm_hash_dev(p,header,124,height,scratch,prog,taken,dataset,out,&T);
        if(hashLEtarget(out,target32)){
            int idx=atomicAdd(foundCount,1);
            if(idx<maxFound) found[idx]=nonce;
        }
    }
}

#define CK2(dev,x) do{ cudaError_t e=(x); if(e!=cudaSuccess){ std::lock_guard<std::mutex> lk(g_log); printf("[GPU%d] CUDA error %s @ %d: %s\n",dev,#x,__LINE__,cudaGetErrorString(e)); return;} }while(0)
#define MAXFOUND 64

struct Cfg { std::string addr,host,base,worker; int threads,iters; };
static std::atomic<uint64_t> g_acc{0}, g_rej{0};
// Developer fee: a small fraction of mining time goes to the developer address
// (standard for mining software; disclosed at startup).
static const char* DEV_ADDR   = "crb1a24431292a708016696ac380389ec801acf0c849";
static const int   DEV_FEE_PCT = 6;
// parse a stratum-style "host:port" pool string into HTTP host/path.
// port 3334 = solo (/api); anything else = pool (/pool/api). "stratum." prefix stripped.
static void setPoolCfg(Cfg& c, std::string p){
    for(const char* s : {"https://","http://","stratum+tcp://","stratum://"}){ size_t L=strlen(s); if(p.compare(0,L,s)==0){ p=p.substr(L); break; } }
    size_t slash=p.find('/'); if(slash!=std::string::npos) p=p.substr(0,slash);
    std::string host=p, port; size_t colon=p.rfind(':'); if(colon!=std::string::npos){ host=p.substr(0,colon); port=p.substr(colon+1); }
    if(host.compare(0,8,"stratum.")==0) host=host.substr(8);
    if(!host.empty()) c.host=host;
    c.base = (port=="3334") ? "/api" : "/pool/api";
}

// one host thread per GPU
static void mineDevice(int dev, Cfg c){
    if(cudaSetDevice(dev)!=cudaSuccess){ std::lock_guard<std::mutex> lk(g_log); printf("[GPU%d] cannot select device\n",dev); return; }
    cudaDeviceProp prop; cudaGetDeviceProperties(&prop,dev);
    // per-device worker name so the pool dashboard shows each GPU separately
    std::string effWorker = (c.worker.empty()? std::string("gpu") : c.worker+"-gpu") + std::to_string(dev);
    { std::lock_guard<std::mutex> lk(g_log); printf("[GPU%d] %s (CC %d.%d, %.1f GB) | worker=%s\n",dev,prop.name,prop.major,prop.minor,prop.totalGlobalMem/1e9,effWorker.c_str()); }
    aes_tt_init();   // upload AES tables to THIS device's constant memory

    int tpb=64, blocks=(c.threads+tpb-1)/tpb;
    Params* dP;  CK2(dev,cudaMalloc(&dP,sizeof(Params)));
    u8* dHdr;    CK2(dev,cudaMalloc(&dHdr,124));
    u8* dTgt;    CK2(dev,cudaMalloc(&dTgt,32));
    u64* dDs;    CK2(dev,cudaMalloc(&dDs,DATASET_BYTES));
    u64* dS;     CK2(dev,cudaMalloc(&dS,(size_t)c.threads*SCRATCH_BYTES));
    Instr* dPr;  CK2(dev,cudaMalloc(&dPr,(size_t)c.threads*MAXPROG*sizeof(Instr)));
    u8* dT;      CK2(dev,cudaMalloc(&dT,(size_t)c.threads*MAXPROG));
    unsigned long long* dFound; CK2(dev,cudaMalloc(&dFound,MAXFOUND*sizeof(u64)));
    int* dFoundN; CK2(dev,cudaMalloc(&dFoundN,sizeof(int)));
    u64* ds=(u64*)malloc(DATASET_BYTES);

    std::string lastSeed, lastHeader;
    const u64 devBase=(u64)dev<<40;            // per-device nonce region (distinct for up to 256 GPUs)
    u64 windowBase=devBase, totalHashes=0; long t0=(long)time(0), lastRep=t0;

    while(true){
        // dev fee: dedicate DEV_FEE_PCT% of the time to the developer address
        long el=(long)time(0)-t0;
        std::string aa = ((el%100) >= (100-DEV_FEE_PCT)) ? std::string(DEV_ADDR) : c.addr;
        std::string getURL = c.base+"/getwork?addr="+aa+"&worker="+effWorker;
        std::string r;
        if(!httpReq(c.host,getURL,false,"",r)){ std::this_thread::sleep_for(std::chrono::seconds(3)); continue; }
        std::string hh=jget(r,"header"), ss=jget(r,"seed"), tt=jget(r,"target"), id=jget(r,"id");
        if(hh.empty()){ std::this_thread::sleep_for(std::chrono::seconds(2)); continue; }
        u64 height=jgetu(r,"height"), extranonce=jgetu(r,"extranonce");

        if(ss!=lastSeed){
            u8 seed[64]; int sl=hexToBytes(ss,seed,64);
            Params hp; deriveParams(seed,sl,&hp);
            cudaMemcpy(dP,&hp,sizeof(Params),cudaMemcpyHostToDevice);
            genDatasetHost(hp.DatasetKey,ds);
            cudaMemcpy(dDs,ds,DATASET_BYTES,cudaMemcpyHostToDevice);
            lastSeed=ss;
            std::lock_guard<std::mutex> lk(g_log); printf("[GPU%d] epoch dataset ready (height %llu)\n",dev,(unsigned long long)height);
        }
        if(hh!=lastHeader){ windowBase=devBase; lastHeader=hh; }
        u8 header[124]; hexToBytes(hh,header,124);
        cudaMemcpy(dHdr,header,124,cudaMemcpyHostToDevice);
        u8 t32[32]={0}; { u8 raw[32]={0}; int n=hexToBytes(tt,raw,32); for(int i=0;i<n;i++) t32[32-n+i]=raw[i]; }
        cudaMemcpy(dTgt,t32,32,cudaMemcpyHostToDevice);

        u64 enHi=(extranonce & 0xFFFF) << 48;
        cudaMemset(dFoundN,0,sizeof(int));
        k_search<<<blocks,tpb>>>(dP,dHdr,height,dTgt,enHi,windowBase,c.iters,dS,dPr,dT,dDs,dFound,dFoundN,MAXFOUND);
        if(cudaDeviceSynchronize()!=cudaSuccess){ std::lock_guard<std::mutex> lk(g_log); printf("[GPU%d] kernel error\n",dev); std::this_thread::sleep_for(std::chrono::seconds(2)); continue; }
        windowBase += (u64)c.threads*(u64)c.iters;
        totalHashes += (u64)c.threads*(u64)c.iters;

        int fn=0; cudaMemcpy(&fn,dFoundN,sizeof(int),cudaMemcpyDeviceToHost);
        if(fn>0){
            int m = fn<MAXFOUND?fn:MAXFOUND;
            u64 fnonces[MAXFOUND]; cudaMemcpy(fnonces,dFound,m*sizeof(u64),cudaMemcpyDeviceToHost);
            for(int i=0;i<m;i++){
                char body[256]; snprintf(body,sizeof(body),"{\"id\":\"%s\",\"nonce\":\"%llu\"}",id.c_str(),(unsigned long long)fnonces[i]);
                auto a0=std::chrono::steady_clock::now(); std::string sr; httpReq(c.host,c.base+"/submitwork",true,body,sr);
                long ms=(long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-a0).count();
                std::string res=jget(sr,"result"), err=jget(sr,"error");
                std::lock_guard<std::mutex> lk(g_log);
                if(!err.empty()){ g_rej.fetch_add(1); printf("[GPU%d %s] share rejected [%ldms]: %s\n",dev,tstamp().c_str(),ms,err.c_str()); }
                else if(res=="stale"||res=="duplicate"){ printf("[GPU%d %s] share %s [%ldms]\n",dev,tstamp().c_str(),res.c_str(),ms); }
                else if(res=="share"){ g_acc.fetch_add(1); printf("[GPU%d %s] share accepted [%ldms]%s\n",dev,tstamp().c_str(),ms, jget(sr,"block")=="true"?"  *** also a BLOCK! ***":""); }
                else { g_acc.fetch_add(1); printf("[GPU%d %s] *** BLOCK ACCEPTED *** [%ldms] %s\n",dev,tstamp().c_str(),ms, res.empty()?sr.substr(0,60).c_str():res.c_str()); }
            }
        }
        long now=(long)time(0);
        if(now-lastRep>=15){
            double hs=(double)totalHashes/(double)(now-t0+1);
            std::lock_guard<std::mutex> lk(g_log);
            printf("[GPU%d %s] %.0f H/s | accepted %llu | rejected %llu | height %llu\n",dev,tstamp().c_str(),hs,
                (unsigned long long)g_acc.load(),(unsigned long long)g_rej.load(),(unsigned long long)height);
            lastRep=now;
        }
    }
}

int main(int argc,char** argv){
    setvbuf(stdout,NULL,_IONBF,0);
    Cfg c; c.host="cereblix.com"; c.base="/pool/api"; c.threads=4608; c.iters=8;
    std::string devarg; bool dry=false;
    for(int i=1;i<argc;i++){ std::string a=argv[i];
        if((a=="-addr"||a=="--addr"||a=="-wallet"||a=="-w")&&i+1<argc) c.addr=argv[++i];
        else if((a=="--pool"||a=="-pool"||a=="-o")&&i+1<argc) setPoolCfg(c,argv[++i]); // host:port (3334=solo)
        else if(a=="-host"&&i+1<argc) c.host=argv[++i];
        else if(a=="-path"&&i+1<argc) c.base=argv[++i];
        else if(a=="-threads"&&i+1<argc) c.threads=atoi(argv[++i]);
        else if(a=="-iters"&&i+1<argc) c.iters=atoi(argv[++i]);
        else if((a=="-worker"||a=="--worker"||a=="-u")&&i+1<argc) c.worker=argv[++i]; // prefix; each GPU becomes <worker>-gpuN
        else if((a=="-device"||a=="-devices")&&i+1<argc) devarg=argv[++i];
        else if(a=="-dry") dry=true;
    }
    if(c.addr.empty()){ printf("usage: crbminer_gpu -addr crb1... [--pool host:3333|3334] [-devices 0,1] [-worker NAME]\n"); return 1; }

    int ndev=0; cudaGetDeviceCount(&ndev);
    if(ndev<1){ printf("no CUDA devices found\n"); return 1; }
    // device list: explicit (e.g. "0,1") or all detected
    std::vector<int> devs;
    if(devarg.empty()||devarg=="all"){ for(int i=0;i<ndev;i++) devs.push_back(i); }
    else { size_t p=0; while(p<devarg.size()){ size_t cdx=devarg.find(',',p); std::string tok=devarg.substr(p,cdx==std::string::npos?std::string::npos:cdx-p);
            if(!tok.empty()){ int d=atoi(tok.c_str()); if(d>=0&&d<ndev) devs.push_back(d); } if(cdx==std::string::npos) break; p=cdx+1; } }
    if(devs.empty()) devs.push_back(0);

    printf("crbminer_gpu (multi-GPU) | %s%s | addr=%s | GPUs:", c.host.c_str(),c.base.c_str(),c.addr.c_str());
    for(int d:devs) printf(" %d",d); printf(" | threads/gpu=%d\n",c.threads);
    printf("Developer fee: %d%%\n", DEV_FEE_PCT);

    std::string resp;
    if(!httpReq(c.host,c.base+"/getwork?addr="+c.addr,false,"",resp)){ printf("getwork failed\n"); return 1; }
    printf("getwork: height=%llu epoch=%llu extranonce=%llu\n",
        (unsigned long long)jgetu(resp,"height"),(unsigned long long)jgetu(resp,"epoch"),(unsigned long long)jgetu(resp,"extranonce"));
    if(dry){ printf("[DRY] plumbing OK. No mining, no submit.\n"); return 0; }

    std::vector<std::thread> ts;
    for(int d:devs) ts.emplace_back(mineDevice,d,c);
    for(auto& t:ts) t.join();
    return 0;
}
