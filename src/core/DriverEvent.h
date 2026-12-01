#pragma once
#include <string>
namespace kncore {
// A policy record is not a successful load. Unknown providers never inherit
// semantics from a coincidentally identical event ID.
inline std::wstring DriverEventKind(const std::wstring &provider,const std::wstring &channel,const std::wstring &id,const std::wstring &type,const std::wstring &image) {
    if(provider==L"Service Control Manager" && channel==L"System" && id==L"7045") {
        return type==L"%%1" || type==L"%%2" || type==L"kernel mode driver" || type==L"file system driver" || type==L"1" || type==L"2" ? L"DriverServiceRegistration" : L"ServiceTypeUnconfirmed";
    }
    if(provider==L"Microsoft-Windows-Sysmon" && channel==L"Microsoft-Windows-Sysmon/Operational" && id==L"6")return image.empty()?L"IncompleteDriverLoadRecord":L"DriverLoadObserved";
    if(provider==L"Microsoft-Windows-CodeIntegrity" && channel==L"Microsoft-Windows-CodeIntegrity/Operational" && (id==L"3076" || id==L"3077")) {
        if(image.size()<4 || _wcsicmp(image.c_str()+image.size()-4,L".sys"))return L"DriverAssociationUnknown";
        return id==L"3076" ? L"PolicyAudit":L"LoadAttemptBlocked";
    }
    return {};
}
}
