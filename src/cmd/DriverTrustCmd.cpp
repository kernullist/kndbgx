#include "CommandSpec.h"
#include "DriverSigner.h"
#include "../core/ResultStore.h"
#include <array>
namespace kncmd {
namespace {
using trust::V;
using Version=std::array<WORD,4>;
bool ParseVersion(const std::wstring &s, Version &v) {
    size_t start=0;
    for(size_t i=0;i<4;++i){auto end=s.find(L'.',start);if((end==s.npos)!=(i==3))return false;
        auto part=s.substr(start,end-start); if(part.empty() || part.size()>5 || part.find_first_not_of(L"0123456789")!=part.npos)return false;
        auto n=std::stoul(part);if(n>65535)return false;v[i]=static_cast<WORD>(n);start=end+1;}
    return true;
}
std::wstring FullName(knutil::FileReader &file){std::wstring s(32768,L'\0');DWORD n=GetFinalPathNameByHandleW(file.NativeHandle(),s.data(),static_cast<DWORD>(s.size()),0);if(!n || n>=s.size())return {};s.resize(n);return s;}
std::wstring VersionInfo(const std::wstring &path,Version &version){
    DWORD ignored=0; DWORD size=GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL,path.c_str(),&ignored);
    if(!size || size>1024*1024)return {};std::vector<BYTE> bytes(size);
    if(!GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL,path.c_str(),0,size,bytes.data()))return {};
    void *ptr=nullptr;UINT len=0;
    if(!VerQueryValueW(bytes.data(),L"\\",&ptr,&len)||len<sizeof(VS_FIXEDFILEINFO))return {};
    auto &f=*static_cast<VS_FIXEDFILEINFO*>(ptr);if(f.dwSignature!=0xfeef04bd)return {};
    version={HIWORD(f.dwFileVersionMS),LOWORD(f.dwFileVersionMS),HIWORD(f.dwFileVersionLS),LOWORD(f.dwFileVersionLS)};
    if(!VerQueryValueW(bytes.data(),L"\\VarFileInfo\\Translation",&ptr,&len)||len!=4)return {};
    auto lang=static_cast<WORD*>(ptr);wchar_t key[90]{};swprintf_s(key,L"\\StringFileInfo\\%04x%04x\\ProductName",lang[0],lang[1]);
    if(!VerQueryValueW(bytes.data(),key,&ptr,&len)||!len||len>1024)return {};auto text=static_cast<wchar_t*>(ptr);
    return text[len-1]==0 ? std::wstring(text,len-1):L"";
}
bool Hash(const std::wstring &s){return s.size()==64 && s.find_first_not_of(L"0123456789abcdefABCDEF")==s.npos;}
}
void DriverTrustCommand(Ctx &ctx){
    knutil::FileReader file(ctx.Args[1],true); std::vector<BYTE> bytes;std::wstring path=FullName(file);
    if(path.empty() || !file.Size() || file.Size()>64*1024*1024){ctx.Out.Fail(kncore::Status::IOError,L"Invalid or oversized subject file");return;}
    bytes.resize(static_cast<size_t>(file.Size()));if(!file.Read(0,bytes)){ctx.Out.Fail(kncore::Status::IOError,L"Cannot read selected file");return;}
    auto hash=knutil::Sha256Bytes(bytes);V refs;
    if(!Hash(hash)||!knutil::ReadArtifactJson(ctx.Args[2],refs)||refs.Get(L"schema").AsString(L"")!=L"kndbgx.driver-reference.v1" || !refs.Get(L"entries").IsArray() || refs.Get(L"entries").Items().size()>2048){ctx.Out.Fail(kncore::Status::InvalidInput,L"Invalid reference list or file digest");return;}
    auto summary=V::MakeObject();summary.Set(L"kind",V(L"DriverTrustCard"));summary.Set(L"path",V(path));summary.Set(L"sha256",V(hash));
    for(auto k:{L"source",L"revision",L"asOf"}){auto s=trust::Trim(refs.Get(k).AsString(L""));if(s.empty()||s.size()>256){ctx.Out.Fail(kncore::Status::InvalidInput,L"Missing source, revision or as-of date");return;}summary.Set(k,V(s));}
    WINTRUST_FILE_INFO info{};info.cbStruct=sizeof(info);info.hFile=file.NativeHandle();info.pcwszFilePath=path.c_str();
    WINTRUST_DATA data{};data.dwUnionChoice=WTD_CHOICE_FILE;data.pFile=&info;
    std::wstring publisher,catPublisher;auto &r=ctx.Out.Details;auto embedded=trust::Verify(data,L"EmbeddedSignature",hash,publisher);r.Rows.Push(embedded);
    if(ctx.Args.size()>3 && ctx.Args[3]!=L"-"){
        auto catalog=trust::Catalog(file,path,ctx.Args[3],hash,catPublisher);r.Rows.Push(catalog);
        if(catalog.Get(L"kind").AsString(L"")==L"CatalogNotVerified") {
            ++r.Collected.Unknown;
            r.Limitations.Push(catalog);
        }
        if(catalog.Get(L"trustedOfflineWithoutRevocation").AsBool(false)){
            if(!embedded.Get(L"trustedOfflineWithoutRevocation").AsBool(false))publisher=catPublisher;
            else if(!trust::Equal(publisher,catPublisher))publisher.clear();
        }
    }
    Version version{};auto product=VersionInfo(path,version);auto name=std::filesystem::path(path).filename().wstring();
    summary.Set(L"verifiedPublisher",publisher.empty()?V():V(publisher));summary.Set(L"product",product.empty()?V():V(product));
    if(!product.empty())summary.Set(L"fileVersion",V(std::to_wstring(version[0])+L"."+std::to_wstring(version[1])+L"."+std::to_wstring(version[2])+L"."+std::to_wstring(version[3])));
    FILETIME now{};GetSystemTimePreciseAsFileTime(&now);summary.Set(L"verifiedAtUtcFileTime",V(std::to_wstring((static_cast<uint64_t>(now.dwHighDateTime)<<32)|now.dwLowDateTime)));
    summary.Set(L"memoryFileIdentity",V(L"Unverified"));summary.Set(L"incidentAbuse",V(L"Not established by file evidence"));r.Rows.Push(summary);
    if (ctx.Args.size() > 4) {
        const auto entry = kncore::Results().Find(ctx.Args[4]);
        auto audit = V::MakeObject();
        audit.Set(L"auditResultId", V(ctx.Args[4]));
        bool compared = false, matched = false;
        const wchar_t *reason = !entry ? L"ResultNotRetained" : L"NotDriverAudit";
        if (entry && entry->Data.CommandId == L"driver-audit") {
            reason = L"NoComparableFileDigest";
            for (const auto &row : entry->Data.Rows.Items()) {
                auto digest = row.Get(L"sha256").AsString(L"");
                if (row.Get(L"kind").AsString(L"") != L"FileEvidence" || !Hash(digest)) continue;
                compared = true;
                matched = trust::Equal(hash, digest);
                reason = matched ? L"HashMatch" : L"DifferentHash";
                audit.Set(L"originalFileEvidence", row);
                if (matched) break;
            }
        }
        if (!compared) ++r.Collected.Unknown;
        audit.Set(L"auditComparison", V(reason));
        audit.Set(L"auditFileHashMatches", compared ? V(matched) : V());
        r.Rows.Push(audit);
    }
    size_t index=0;for(const auto &e:refs.Get(L"entries").Items()){
        if(ctx.Session.Cancelled()){r.State=kncore::Status::Cancelled;break;}
        auto row=V::MakeObject();row.Set(L"referenceIndex",V(static_cast<double>(index++)));auto str=[&](const wchar_t *k){return e.Get(k).AsString(L"");};
        std::wstring verdict=L"InvalidReferenceEntry";auto k=str(L"kind");
        if(k==L"maliciousHash" && Hash(str(L"sha256")))verdict=trust::Equal(hash,str(L"sha256"))?L"MaliciousFileHashMatch":L"DifferentHash";
        if(k==L"vulnerableVersion"){Version lo{},hi{};auto org=trust::Trim(str(L"publisher"));
            if(org.empty()||str(L"product").empty()||str(L"fileName").empty()||!ParseVersion(str(L"min"),lo)||!ParseVersion(str(L"max"),hi)||hi<lo)verdict=L"InvalidReferenceEntry";
            else if(publisher.empty())verdict=L"PublisherUnverified";
            else if(product.empty())verdict=L"ProductUnverified";
            else if(!trust::Equal(name,str(L"fileName")))verdict=L"DifferentFilename";
            else{const bool samePublisher=trust::Equal(publisher,org),sameProduct=trust::Equal(product,str(L"product"));
                if(!samePublisher&&!sameProduct)verdict=L"FilenameOnly";
                else if(!samePublisher)verdict=L"PublisherMismatch";
                else if(!sameProduct)verdict=L"ProductMismatch";
                else verdict=version>=lo && version<=hi?L"VulnerableVersionMatch":L"OutsideVersionRange";}}
        row.Set(L"match",V(verdict));row.Set(L"kind",V(k));r.Rows.Push(row);
        if(verdict==L"InvalidReferenceEntry"||verdict==L"PublisherUnverified"||verdict==L"ProductUnverified")++r.Collected.Unknown;
    }
    r.Source=L"Selected disk file; host offline trust policy";r.Collected.Complete=r.State==kncore::Status::Success&&!r.Collected.Unknown;
    if(!r.Collected.Complete&&r.State==kncore::Status::Success)r.State=kncore::Status::Partial;
    for(size_t i=0;i<std::min<size_t>(r.Rows.Items().size(),128);++i)ctx.Out.AddLine(r.Rows.Items()[i].Write());
}
}
