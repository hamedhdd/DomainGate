@{
    RootModule        = 'DomainGate.psm1'
    ModuleVersion     = '1.8.0'
    GUID              = 'a4b8d190-51ce-44d8-98f2-415d0b1e7c33'
    Author            = 'DomainGate'
    Description       = 'PowerShell management module for DomainGate Windows Active Directory MFA endpoints.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @('Register-DomainGateMachine', 'Request-DomainGateAutoEnroll', 'Test-DomainGateConnection', 'Get-DomainGateStatus')
}
