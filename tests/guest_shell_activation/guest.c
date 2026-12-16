#define IMP __declspec(dllimport)
typedef unsigned long U32;
typedef unsigned short U16;
typedef void* P;
typedef const void* R;
IMP long CoInitializeEx(P,U32);
IMP void CoUninitialize(void);
IMP long CoCreateInstance(R,P,U32,R,P*);
IMP long SHGetImageList(int,R,P*);
IMP long SHCreateItemFromIDList(R,R,P*);
IMP long SHCreateItemFromParsingName(const U16*,P,R,P*);
IMP long CreateStreamOnHGlobal(P,int,P*);
IMP P GetStdHandle(U32);
IMP int WriteFile(P,R,U32,U32*,P);
IMP __declspec(noreturn) void ExitProcess(U32);
typedef long (*Query)(P,R,P*);
typedef U32 (*Release)(P);
typedef long (*Register)(P,P,R,U32*);
typedef long (*Revoke)(P,U32);
typedef long (*Get)(P,U32,R,P*);
typedef long (*Size)(P,int*,int*);
#define SLOT(p,i,T) ((T)(*(P**)(p))[i])
static const U32 CLSID_GIT[]={0x323,0,0xc0,0x46000000};
static const U32 IID_GIT[]={0x146,0,0xc0,0x46000000};
static const U32 IID_Stream[]={0xc,0,0xc0,0x46000000};
static const U32 IID_Marshal[]={3,0,0xc0,0x46000000};
static const U32 IID_Item[]={0x43826d1e,0x42eee718,0xe2a155bc,0xfe7bc361};
static const U32 IID_List[]={0x46eb5926,0x4017582e,0x99e8df9f,0x5009aa8d};
static void wr(const char* s) {
    U32 n=0,done;
    while (s[n]) ++n;
    WriteFile(GetStdHandle((U32)-11),s,n,&done,0);
}
static void num(const char* name,U32 value) {
    char s[]="=0x00000000 ";
    for (int i=0;i<8;++i) s[3+i]="0123456789abcdef"[(value>>(28-4*i))&15];
    wr(name);
    wr(s);
}
static int roundtrip(P git,P object,R iid) {
    P copy=0,marshaler=0;
    U32 cookie=0;
    num("MarshalQI",SLOT(object,0,Query)(object,IID_Marshal,&marshaler));
    if (marshaler) SLOT(marshaler,2,Release)(marshaler);
    U32 r=SLOT(git,3,Register)(git,object,iid,&cookie);
    num("register",r);
    num("cookie",cookie);
    if (r || !cookie) return 1;
    r=SLOT(git,5,Get)(git,cookie,iid,&copy);
    num("get",r);
    if (copy) SLOT(copy,2,Release)(copy);
    U32 revoke=SLOT(git,4,Revoke)(git,cookie);
    num("revoke",revoke);
    return r || !copy || revoke;
}
void ProbeEntry(void) {
    P git=0,list=0;
    U16 desktop=0;
    int x=0,y=0;
    U32 status=0;
    long init = CoInitializeEx(0, 2);
    num("CoInit", init);
    if (init < 0) ExitProcess(16);
    num("SHGetImageList",SHGetImageList(2,IID_List,&list));
    if (list) {
        num("GetIconSize",SLOT(list,16,Size)(list,&x,&y));
        num("x",x);
        num("y",y);
        SLOT(list,2,Release)(list);
    }
    wr("\n");
    num("CreateGIT",CoCreateInstance(CLSID_GIT,0,1,IID_GIT,&git));
    wr("\n");
    if (!git) ExitProcess(16);
    for (U32 i=0;i<3;++i) {
        P object=0;
        U32 hr;
        if (i==0) hr=SHCreateItemFromIDList(&desktop,IID_Item,&object);
        if (i==1) hr=SHCreateItemFromParsingName(L"C:\\Users\\Administrator\\Desktop\\activation-probe.txt",0,IID_Item,&object);
        if (i==2) hr=CreateStreamOnHGlobal(0,1,&object);
        num(i==0?"Desktop":i==1?"File":"IStream",hr);
        if (hr || !object || roundtrip(git,object,i==2?IID_Stream:IID_Item)) status|=1u<<i;
        if (object) SLOT(object,2,Release)(object);
        wr("\n");
    }
    SLOT(git,2,Release)(git);
    CoUninitialize();
    ExitProcess(status);
}

