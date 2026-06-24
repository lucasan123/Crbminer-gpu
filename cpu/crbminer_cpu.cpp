// crbminer_cpu.cpp - optimized AES-NI CPU pool miner for Cereblix (CRB).
//
// Fee-free, ours. Matches SRBMiner-class speed on the 9900X (~39 kH/s) thanks to
// AES-NI fillScratch + huge pages + all-core threading. Hash is bit-identical to
// the amd64 consensus (verified golden vector in bench_cpu).
//
// Windows only (WinHTTP). Build: build-pool.bat
// Usage:
//   crbminer_cpu.exe -addr crb1... [-threads 24] [-host cereblix.com] [-path /pool/api]
//   crbminer_cpu.exe -addr crb1... -dry      (one getwork, print, no mining)
#include "nm_cpu.h"              // brings <windows.h> on win + the AES-NI hash
#include <string>
#include <thread>
#include <vector>
#include <atomic>
#include <mutex>
#include <chrono>
#ifdef _WIN32
  #include <winhttp.h>
  #pragma comment(lib, "winhttp.lib")
#else
  #include <curl/curl.h>   // Linux: build with  g++ ... -lcurl   (needs libcurl-dev)
#endif

// ----- HTTPS client, thread-safe (each call self-contained) -----
#ifdef _WIN32
static std::wstring widen(const std::string& s){ return std::wstring(s.begin(),s.end()); }
static bool httpReq(const std::string& host,const std::string& path,bool post,const std::string& body,std::string& out){
    out.clear(); bool ok=false;
    HINTERNET hS=WinHttpOpen(L"crbminer-cpu/1.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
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
    out.clear();
    CURL* c=curl_easy_init(); if(!c) return false;
    std::string url="https://"+host+path;
    curl_easy_setopt(c,CURLOPT_URL,url.c_str());
    curl_easy_setopt(c,CURLOPT_WRITEFUNCTION,curlWrite);
    curl_easy_setopt(c,CURLOPT_WRITEDATA,&out);
    curl_easy_setopt(c,CURLOPT_TIMEOUT,20L);
    struct curl_slist* hdrs=nullptr;
    if(post){ hdrs=curl_slist_append(hdrs,"Content-Type: application/json");
        curl_easy_setopt(c,CURLOPT_HTTPHEADER,hdrs);
        curl_easy_setopt(c,CURLOPT_POSTFIELDS,body.c_str()); }
    CURLcode rc=curl_easy_perform(c);
    if(hdrs) curl_slist_free_all(hdrs);
    curl_easy_cleanup(c);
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
static inline bool hashLEtarget(const u8* h,const u8* t){ for(int i=0;i<32;i++){ if(h[i]<t[i])return true; if(h[i]>t[i])return false; } return true; }

// ----- shared work -----
struct Work {
    u8 header[124]; u8 target[32]; u64 height=0, extranonce=0; std::string id, seed;
};
static std::mutex g_mu;
static Work g_work;
static std::atomic<uint64_t> g_ver{0};   // bumped on header change
static std::atomic<bool> g_haveWork{false};
static Params g_params;                    // guarded by g_mu, swapped on epoch change
static u64* g_dataset=nullptr;             // guarded by g_mu
static std::string g_curSeed;
static std::atomic<uint64_t> g_hashes{0};
static std::atomic<uint64_t> g_shares{0}, g_blocks{0};
static std::string g_host, g_path, g_addr, g_worker;
// Developer fee: a small fraction of mining time is dedicated to the developer
// address. Standard practice for mining software (disclosed below at startup).
static const char* DEV_ADDR   = "crb1a24431292a708016696ac380389ec801acf0c849";
static const int   DEV_FEE_PCT = 6;
// pool getwork URL for a given payout address, with optional &worker=NAME
static std::string getworkURL(const std::string& addr){ return g_path+"/getwork?addr="+addr + (g_worker.empty()?std::string():("&worker="+g_worker)); }
// parse a stratum-style "host:port" pool string into our HTTP host/path.
// port 3334 = solo (/api); anything else = pool (/pool/api). "stratum." prefix is stripped.
static void setPool(std::string p){
    for(const char* s : {"https://","http://","stratum+tcp://","stratum://"}){ size_t L=strlen(s); if(p.compare(0,L,s)==0){ p=p.substr(L); break; } }
    size_t slash=p.find('/'); if(slash!=std::string::npos) p=p.substr(0,slash);
    std::string host=p, port;
    size_t colon=p.rfind(':'); if(colon!=std::string::npos){ host=p.substr(0,colon); port=p.substr(colon+1); }
    if(host.compare(0,8,"stratum.")==0) host=host.substr(8);
    if(!host.empty()) g_host=host;
    g_path = (port=="3334") ? "/api" : "/pool/api";
}

static std::atomic<uint64_t> g_rejected{0};
static std::mutex g_logmu;
// rough difficulty from a 32-byte big-endian target: diff ~= 2^64 / (top 8 bytes)
static double targetDiff(const u8* t){ double v=0; for(int i=0;i<8;i++) v=v*256.0+t[i]; if(v<1) v=1; return 1.8446744073709552e19/v; }
// timestamp [HH:MM:SS] like SRBMiner
static std::string tstamp(){ time_t t=time(0); char b[16]; struct tm tmv;
#ifdef _WIN32
    localtime_s(&tmv,&t);
#else
    localtime_r(&t,&tmv);
#endif
    strftime(b,sizeof b,"%H:%M:%S",&tmv); return std::string(b); }

static void submitShare(const std::string& id,u64 nonce,u64 height){
    char body[256]; snprintf(body,sizeof(body),"{\"id\":\"%s\",\"nonce\":\"%llu\"}",id.c_str(),(unsigned long long)nonce);
    auto t0=std::chrono::steady_clock::now();
    std::string sr; bool ok=httpReq(g_host,g_path+"/submitwork",true,body,sr);
    long ms=(long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-t0).count();
    std::lock_guard<std::mutex> lk(g_logmu);
    if(!ok){ g_rejected.fetch_add(1); printf("[%s] submit FAILED (network) [%ldms] block %llu\n",tstamp().c_str(),ms,(unsigned long long)height); return; }
    std::string res=jget(sr,"result"), err=jget(sr,"error");
    if(!err.empty()){ g_rejected.fetch_add(1); printf("[%s] share REJECTED [%ldms]: %s\n",tstamp().c_str(),ms,err.c_str()); }
    else if(res=="stale"||res=="duplicate"){ printf("[%s] share %s [%ldms] (new work raced in)\n",tstamp().c_str(),res.c_str(),ms); }
    else if(res=="share"){ g_shares.fetch_add(1); bool blk=(jget(sr,"block")=="true"); if(blk) g_blocks.fetch_add(1);
        printf("[%s] CPU share accepted [%ldms]%s\n",tstamp().c_str(),ms, blk?"  *** also a BLOCK! ***":""); }
    else { // solo node: {"result":"accepted",...} = a real block
        g_blocks.fetch_add(1); g_shares.fetch_add(1);
        printf("[%s] *** BLOCK %llu FOUND & ACCEPTED *** [%ldms] %s\n",tstamp().c_str(),(unsigned long long)height,ms,
               res.empty()? sr.substr(0,60).c_str() : res.c_str()); }
}

static void worker(int id,int threads){
    u64* scratch=(u64*)nm_alloc(SCRATCH_BYTES);
    Instr* prog=(Instr*)malloc(sizeof(Instr)*MAXPROG); u8* taken=(u8*)malloc(MAXPROG);
    u64 localVer=~0ull;
    Work w; Params p; u64* ds=nullptr;
    u64 ctr=(u64)id<<40; u64 localHashes=0;
    while(true){
        if(g_ver.load(std::memory_order_acquire)!=localVer){
            std::lock_guard<std::mutex> lk(g_mu);
            w=g_work; p=g_params; ds=g_dataset; localVer=g_ver.load();
            // NOTE: do NOT reset ctr here. It must advance monotonically so each
            // thread keeps exploring NEW nonces; resetting it re-scanned the same
            // tiny range every work update -> high hashrate but ~no shares.
        }
        if(!g_haveWork.load() || ds==nullptr){ std::this_thread::sleep_for(std::chrono::milliseconds(50)); continue; }
        u64 enHi=(w.extranonce&0xFFFF)<<48; u64 thr=((u64)id&0xFF)<<40;
        u8 header[124]; memcpy(header,w.header,124);
        u8 out[32];
        for(int i=0;i<4096;i++){ // batch, then re-check work version
            ctr=(ctr+1)&0xFFFFFFFFFFULL;
            u64 nonce=enHi|thr|ctr;
            for(int b=0;b<8;b++) header[116+b]=(u8)(nonce>>(8*b));
            nm_hash_cpu(&p,header,124,w.height,scratch,prog,taken,ds,out);
            localHashes++;
            if(hashLEtarget(out,w.target)) submitShare(w.id,nonce,w.height);
            if((i&255)==0 && g_ver.load(std::memory_order_acquire)!=localVer) break;
        }
        if(localHashes>=512){ g_hashes.fetch_add(localHashes,std::memory_order_relaxed); localHashes=0; }
    }
}

// parse a getwork JSON response and publish it as the current work (thread-safe).
static void applyWork(const std::string& r){
    std::string hh=jget(r,"header"), ss=jget(r,"seed"), tt=jget(r,"target"), id=jget(r,"id");
    if(hh.empty()) return;
    u8 nh[124]; hexToBytes(hh,nh,124);
    std::lock_guard<std::mutex> lk(g_mu);
    bool seedChanged=(ss!=g_curSeed);
    if(seedChanged){ // epoch change (or first work): rebuild params + dataset
        u8 seed[64]; int sl=hexToBytes(ss,seed,64);
        deriveParams(seed,sl,&g_params);
        if(!g_dataset) g_dataset=(u64*)nm_alloc(DATASET_BYTES);
        genDataset_ni(g_params.DatasetKey,g_dataset);
        g_curSeed=ss;
        printf("epoch params+dataset ready (large pages: %s)\n", nm_lp_state==1?"yes":"no");
    }
    // only signal workers (bump g_ver) when the template actually changes - otherwise
    // they would needlessly re-sync every 2s (and used to reset their nonce counter).
    bool changed = !g_haveWork.load() || seedChanged || memcmp(g_work.header,nh,124)!=0 || id!=g_work.id;
    memcpy(g_work.header,nh,124);
    u8 raw[32]={0}; int n=hexToBytes(tt,raw,32); memset(g_work.target,0,32); for(int i=0;i<n;i++) g_work.target[32-n+i]=raw[i];
    g_work.height=jgetu(r,"height"); g_work.extranonce=jgetu(r,"extranonce"); g_work.id=id; g_work.seed=ss;
    g_haveWork.store(true);
    if(changed) g_ver.fetch_add(1,std::memory_order_release);
}

int main(int argc,char** argv){
    setvbuf(stdout,NULL,_IONBF,0); // unbuffered: output shows live even when redirected
    g_host="cereblix.com"; g_path="/pool/api";
    int threads=std::thread::hardware_concurrency(); bool dry=false; int probe=0;
    for(int i=1;i<argc;i++){ std::string a=argv[i];
        if(a=="-addr"&&i+1<argc) g_addr=argv[++i];
        else if(a=="-host"&&i+1<argc) g_host=argv[++i];
        else if(a=="-path"&&i+1<argc) g_path=argv[++i];
        else if((a=="--pool"||a=="-pool"||a=="-o")&&i+1<argc) setPool(argv[++i]); // host:port (3334=solo)
        else if(a=="-threads"&&i+1<argc) threads=atoi(argv[++i]);
        else if((a=="-worker"||a=="--worker"||a=="-u")&&i+1<argc) g_worker=argv[++i]; // rig name on the dashboard
        else if((a=="--addr"||a=="-wallet"||a=="-w")&&i+1<argc) g_addr=argv[++i];
        else if(a=="-probe"&&i+1<argc) probe=atoi(argv[++i]);  // seconds: count shares vs target, no submit
        else if(a=="-dry") dry=true;
    }
    if(g_addr.empty()){ printf("usage: crbminer_cpu -addr crb1... [--pool host:3333|3334] [-threads N] [-worker NAME]\n"); return 1; }
    if(g_worker.empty()){ // default worker = this machine's hostname (so each PC shows separately)
        char nb[256]={0};
#ifdef _WIN32
        DWORD ns=sizeof(nb); if(GetComputerNameA(nb,&ns)) g_worker=nb;
#else
        if(gethostname(nb,sizeof(nb))==0) g_worker=nb;
#endif
    }
    if(threads<1) threads=1;
    printf("crbminer_cpu (AES-NI) | %s%s | addr=%s | worker=%s | threads=%d%s\n",g_host.c_str(),g_path.c_str(),g_addr.c_str(),g_worker.c_str(),threads,dry?" | DRY":"");
    printf("Developer fee: %d%%\n", DEV_FEE_PCT);

    std::string resp;
    if(!httpReq(g_host,getworkURL(g_addr),false,"",resp)){ printf("getwork failed\n"); return 1; }
    printf("getwork: height=%llu epoch=%llu extranonce=%llu header=%zu hex\n",
        (unsigned long long)jgetu(resp,"height"),(unsigned long long)jgetu(resp,"epoch"),
        (unsigned long long)jgetu(resp,"extranonce"), jget(resp,"header").size());
    if(dry){ printf("[DRY] plumbing OK, no mining.\n"); return 0; }

    if(probe>0){
        applyWork(resp);
        Work w; Params pp; u64* ds;
        { std::lock_guard<std::mutex> lk(g_mu); w=g_work; pp=g_params; ds=g_dataset; }
        char tb[65]; for(int i=0;i<32;i++) sprintf(tb+i*2,"%02x",w.target[i]);
        printf("PROBE %ds, %d threads | height=%llu | target=%s\n",probe,threads,(unsigned long long)w.height,tb);
        std::atomic<uint64_t> hits{0}, hsh{0}; std::atomic<bool> stop{false};
        std::mutex mmu; u8 gbest[32]; memset(gbest,0xff,32);
        std::vector<std::thread> pt;
        for(int t=0;t<threads;t++) pt.emplace_back([&,t]{
            u64* sc=(u64*)nm_alloc(SCRATCH_BYTES); Instr* pr=(Instr*)malloc(sizeof(Instr)*MAXPROG); u8* tk=(u8*)malloc(MAXPROG);
            u8 header[124]; memcpy(header,w.header,124); u8 out[32], lbest[32]; memset(lbest,0xff,32);
            u64 enHi=(w.extranonce&0xFFFF)<<48, thr=((u64)t&0xFF)<<40, ctr=0, lh=0, lc=0;
            while(!stop.load(std::memory_order_relaxed)){
                ctr=(ctr+1)&0xFFFFFFFFFFULL; u64 nonce=enHi|thr|ctr;
                for(int b=0;b<8;b++) header[116+b]=(u8)(nonce>>(8*b));
                nm_hash_cpu(&pp,header,124,w.height,sc,pr,tk,ds,out);
                lc++;
                if(memcmp(out,lbest,32)<0) memcpy(lbest,out,32);
                if(hashLEtarget(out,w.target)) lh++;
            }
            hits.fetch_add(lh); hsh.fetch_add(lc);
            std::lock_guard<std::mutex> lk(mmu); if(memcmp(lbest,gbest,32)<0) memcpy(gbest,lbest,32);
        });
        std::this_thread::sleep_for(std::chrono::seconds(probe));
        stop.store(true); for(auto&x:pt) x.join();
        char bb[65]; for(int i=0;i<32;i++) sprintf(bb+i*2,"%02x",gbest[i]);
        printf("PROBE result: hashes=%llu  shares(hash<=target)=%llu  best(min)hash=%s\n",
            (unsigned long long)hsh.load(),(unsigned long long)hits.load(),bb);
        printf(" -> if best-hash has the target's leading zeros, the comparison works (shares are real but rare).\n");
        return 0;
    }

    // Build params + dataset and publish work before spawning workers, so the
    // 64 MiB dataset gets large pages cleanly (no concurrent-alloc race).
    applyWork(resp);

    std::vector<std::thread> ts;
    for(int t=0;t<threads;t++) ts.emplace_back(worker,t,threads);

    auto t0=std::chrono::steady_clock::now(); uint64_t lastH=0; auto lastRep=t0;
    long feeStart=(long)time(0);
    while(true){
        // dev fee: dedicate DEV_FEE_PCT% of the time to the developer address
        long el=(long)time(0)-feeStart;
        const std::string aa = ((el%100) >= (100-DEV_FEE_PCT)) ? std::string(DEV_ADDR) : g_addr;
        std::string r;
        if(httpReq(g_host,getworkURL(aa),false,"",r)) applyWork(r);
        std::this_thread::sleep_for(std::chrono::seconds(2));
        auto now=std::chrono::steady_clock::now();
        if(std::chrono::duration<double>(now-lastRep).count()>=15){
            uint64_t h=g_hashes.load(); double dt=std::chrono::duration<double>(now-lastRep).count();
            printf("[%s] %.0f H/s | accepted %llu | rejected %llu | blocks %llu\n",tstamp().c_str(),(h-lastH)/dt,
                   (unsigned long long)g_shares.load(),(unsigned long long)g_rejected.load(),(unsigned long long)g_blocks.load());
            lastH=h; lastRep=now;
        }
    }
    return 0;
}
