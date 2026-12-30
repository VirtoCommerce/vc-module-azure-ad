namespace VirtoCommerce.AzureAD.Core.Models;

public class AzureADOptions
{
    /// <summary>
    /// Determines whether the user authentication via Azure Active Directory is enabled.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Sets AuthenticationType value for Azure AD authentication provider.
    /// </summary>
    public string AuthenticationType { get; set; } = "AzureAD";

    /// <summary>
    /// Sets human-readable caption for Azure AD authentication provider. It is visible on sign-in page.
    /// </summary>
    public string AuthenticationCaption { get; set; } = "Azure Active Directory";

    /// <summary>
    /// Application ID of the VirtoCommerce platform application registered in Azure Active Directory. It can be found 
    /// in the Azure control panel: Azure Active Directory > App registrations > (platform app) > Application ID
    /// (e.g. 01234567-89ab-cdef-0123-456789abcdef).
    /// </summary>
    public string ApplicationId { get; set; }

    /// <summary>
    /// ID of the Azure AD domain that will be used for authentication. It can be found in the Azure control panel:
    /// Azure Active Directory > Properties > Directory ID (e.g. abcdef01-2345-6789-abcd-ef0123456789).
    /// </summary>
    public string TenantId { get; set; }

    /// <summary>
    /// URL of the Azure AD endpoint used for authentication (usually https://login.microsoftonline.com/).
    /// </summary>
    public string AzureAdInstance { get; set; } = "https://login.microsoftonline.com/";

    /// <summary>
    /// The endpoint version suffix. Valid values are '', '/v1.1' and '/v2.0'.
    /// </summary>
    public string VersionSuffix { get; set; }

    /// <summary>
    /// Default user type for users created by Azure AD accounts.
    /// </summary>
    public string DefaultUserType { get; set; } = "Manager";

    /// <summary>
    /// Default user roles for users created by Azure AD accounts.
    /// </summary>
    public string[] DefaultUserRoles { get; set; }

    //
    // Summary:
    //     Gets or sets the discovery endpoint for obtaining metadata
    public string MetadataAddress { get; set; }

    /// <summary>
    /// Check preferred_username claim as a fallback scenario in case when UPN claim is not set
    /// </summary>
    public bool UsePreferredUsername { get; set; }

    /// <summary>
    /// Check email claim as a fallback scenario in case when UPN claim is not set
    /// </summary>
    public bool UseEmail { get; set; }

    /// <summary>
    /// Allows to configure Token Validation Parameters. Supported values: Default - generic OpenID Connect provider, MultitenantAzureAD and Disabled.
    /// </summary>
    public ValidateIssuerType ValidateIssuer { get; set; }

    /// <summary>
    /// Login type priority
    /// </summary>
    public int Priority { get; set; }

    /// <summary>
    /// Allow creating new user when a user authenticates via AD for the first time
    /// </summary>
    public bool AllowCreateNewUser { get; set; } = true;

    /// <summary>
    /// Display dedicated login form or not
    /// </summary>
    public bool HasLoginForm { get; set; } = true;

    /// <summary>
    /// When true, signing out of Virto Commerce also signs the user out of Microsoft Entra ID.
    /// By default, only the Virto Commerce session is ended.
    /// </summary>
    public bool SignOutFromProvider { get; set; }

    /// <summary>
    /// The "prompt" parameter of the sign-in request. By default, Microsoft shows the account picker,
    /// but does not ask for a password if the user is still signed in to Microsoft. Set "login" to always ask for a password.
    /// Set an empty value to use the provider's default behavior.
    /// </summary>
    public string Prompt { get; set; } = "select_account";
}
