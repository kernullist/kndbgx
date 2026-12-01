#pragma once
#include "../util/SnapshotStore.h"
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "version.lib")

namespace kncmd::trust
{
using V = knjson::Value;
inline std::wstring Trim(std::wstring v) {
    const auto a=v.find_first_not_of(L" \t\r\n");
    return a==v.npos ? L"" : v.substr(a,v.find_last_not_of(L" \t\r\n")-a+1);
}
inline bool Equal(const std::wstring &a,const std::wstring &b) {
    return !a.empty() && !b.empty() && CompareStringOrdinal(a.data(),static_cast<int>(a.size()),b.data(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;
}
inline V Verify(WINTRUST_DATA &data, const wchar_t *method, const std::wstring &hash, std::wstring &publisher) {
    GUID policy=WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.cbStruct=sizeof(data); data.dwUIChoice=WTD_UI_NONE; data.fdwRevocationChecks=WTD_REVOKE_NONE;
    data.dwStateAction=WTD_STATEACTION_VERIFY; data.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL|WTD_REVOCATION_CHECK_NONE;
    auto hwnd=reinterpret_cast<HWND>(INVALID_HANDLE_VALUE);
    LONG status=WinVerifyTrust(hwnd,&policy,&data);
    struct Close {HWND hwnd; GUID &policy; WINTRUST_DATA &data; ~Close(){data.dwStateAction=WTD_STATEACTION_CLOSE; WinVerifyTrust(hwnd,&policy,&data);} } close{hwnd,policy,data};
    V row=V::MakeObject(); row.Set(L"kind",V(method)); row.Set(L"fileSha256",V(hash)); row.Set(L"hostPolicyStatus",V(kncore::Hex(static_cast<DWORD>(status))));
    row.Set(L"trustedOfflineWithoutRevocation",V(status==ERROR_SUCCESS));
    if(status!=ERROR_SUCCESS) return row;
    auto provider=WTHelperProvDataFromStateData(data.hWVTStateData);
    auto signer=provider ? WTHelperGetProvSignerFromChain(provider,0,FALSE,0) : nullptr;
    auto chain=signer ? WTHelperGetProvCertFromChain(signer,0) : nullptr;
    auto cert=chain ? chain->pCert : nullptr;
    if(!cert || !cert->pCertInfo) return row;
    row.Set(L"signerCertificateSha256",V(knutil::Sha256Bytes({cert->pbCertEncoded,cert->cbCertEncoded})));
    CERT_NAME_INFO *name=nullptr; DWORD size=0;
    const auto &subject=cert->pCertInfo->Subject;
    if(!CryptDecodeObjectEx(X509_ASN_ENCODING,X509_NAME,subject.pbData,subject.cbData,CRYPT_DECODE_ALLOC_FLAG,nullptr,&name,&size)) return row;
    std::unique_ptr<CERT_NAME_INFO,decltype(&LocalFree)> holder(name,LocalFree);
    int count=0;
    for(DWORD i=0;i<name->cRDN;++i) for(DWORD j=0;j<name->rgRDN[i].cRDNAttr;++j) {
        auto &attr=name->rgRDN[i].rgRDNAttr[j]; if(!attr.pszObjId || strcmp(attr.pszObjId,szOID_ORGANIZATION_NAME)) continue;
        ++count; DWORD n=CertRDNValueToStrW(attr.dwValueType,&attr.Value,nullptr,0);
        if(n<2 || n>1024) continue;
        std::wstring value(n,L'\0'); if(CertRDNValueToStrW(attr.dwValueType,&attr.Value,value.data(),n)!=n) continue;
        value.resize(n-1); if(value.find(L'\0')==value.npos) publisher=Trim(value);
    }
    if(count!=1) publisher.clear(); row.Set(L"publisherOrganization",publisher.empty()?V():V(publisher)); return row;
}
inline V Catalog(knutil::FileReader &file,const std::wstring &path,const std::wstring &cat,const std::wstring &hash,std::wstring &publisher) {
    knutil::FileReader locked(cat,true); V result=V::MakeObject(); result.Set(L"kind",V(L"CatalogNotVerified"));
    result.Set(L"catalog",V(cat)); result.Set(L"fileSha256",V(hash));
    if(!locked.IsOpen() || !locked.Size() || locked.Size()>64*1024*1024) {
        result.Set(L"reason",V(!locked.IsOpen()?L"Cannot open selected catalog":!locked.Size()?L"Empty catalog":L"Catalog exceeds size limit"));
        return result;
    }
    result.Set(L"reason",V(L"Cannot prepare catalog membership verification"));
    for(auto algorithm:{BCRYPT_SHA256_ALGORITHM,BCRYPT_SHA1_ALGORITHM}) {
        HCATADMIN admin=nullptr; if(!CryptCATAdminAcquireContext2(&admin,nullptr,algorithm,nullptr,0)) continue;
        struct Release { HCATADMIN h; ~Release(){CryptCATAdminReleaseContext(h,0);} } release{admin};
        BYTE digest[64]{}; DWORD n=sizeof(digest);
        if(!CryptCATAdminCalcHashFromFileHandle2(admin,file.NativeHandle(),&n,digest,0) || !n || n>sizeof(digest)) continue;
        std::wstring tag; for(DWORD i=0;i<n;++i){constexpr wchar_t hex[]=L"0123456789ABCDEF";tag+=hex[digest[i]>>4];tag+=hex[digest[i]&15];}
        WINTRUST_CATALOG_INFO info{}; info.cbStruct=sizeof(info); info.pcwszCatalogFilePath=cat.c_str(); info.pcwszMemberTag=tag.c_str();
        info.hMemberFile=file.NativeHandle(); info.pcwszMemberFilePath=path.c_str(); info.pbCalculatedFileHash=digest; info.cbCalculatedFileHash=n; info.hCatAdmin=admin;
        WINTRUST_DATA data{}; data.dwUnionChoice=WTD_CHOICE_CATALOG; data.pCatalog=&info;
        result=Verify(data,L"SelectedCatalogMemberSignature",hash,publisher); result.Set(L"catalog",V(cat));
        if(result.Get(L"trustedOfflineWithoutRevocation").AsBool(false)) break;
    }
    return result;
}
}
