import CPKCS11
import CaykPKCS11Core

/// The module's only exported symbol. Clients reach everything else through the returned table.
@_cdecl("C_GetFunctionList")
public func C_GetFunctionList(_ output: UnsafeMutablePointer<UnsafeMutablePointer<CK_FUNCTION_LIST>?>?) -> CK_RV {
    guard let output else { return 0x07 }
    output.pointee = PKCS11Module.functionList
    return 0x00
}
