# Azure Active Directory Single Sign-On Module

[![CI status](https://github.com/VirtoCommerce/vc-module-azure-ad/workflows/Module%20CI/badge.svg?branch=dev)](https://github.com/VirtoCommerce/vc-module-azure-ad/actions?query=workflow%3A"Module+CI") [![Quality gate](https://sonarcloud.io/api/project_badges/measure?project=VirtoCommerce_vc-module-azure-ad&metric=alert_status&branch=dev)](https://sonarcloud.io/dashboard?id=VirtoCommerce_vc-module-azure-ad) [![Reliability rating](https://sonarcloud.io/api/project_badges/measure?project=VirtoCommerce_vc-module-azure-ad&metric=reliability_rating&branch=dev)](https://sonarcloud.io/dashboard?id=VirtoCommerce_vc-module-azure-ad) [![Security rating](https://sonarcloud.io/api/project_badges/measure?project=VirtoCommerce_vc-module-azure-ad&metric=security_rating&branch=dev)](https://sonarcloud.io/dashboard?id=VirtoCommerce_vc-module-azure-ad) [![Sqale rating](https://sonarcloud.io/api/project_badges/measure?project=VirtoCommerce_vc-module-azure-ad&metric=sqale_rating&branch=dev)](https://sonarcloud.io/dashboard?id=VirtoCommerce_vc-module-azure-ad)

Azure Active Directory (AD) Single Sign-On (SSO) is a module that provides users with a simplified sign-in experience.
It allows users to access multiple applications with a single set of credentials, eliminating the need to remember
different usernames and passwords for each application.

The Azure AD SSO module integrates Virto Commerce with Azure AD to provide secure authentication and authorization for cloud and on-premises applications.
This helps improve productivity, security, and user satisfaction by reducing the number of times users are prompted for their credentials.

## Key features

* The Azure AD module can be integrated with both the Virto Commerce Platform and the Frontend Application:
* Azure AD supports single-tenant and multi-tenant configurations.
 
## Sign-in and sign-out behavior

By default, signing out of Virto Commerce ends only the Virto Commerce session, and the user stays signed in to Microsoft. When a user signs in, Microsoft shows the account picker, but does not ask for a password if the user is still signed in to Microsoft.

Use these optional settings in the `AzureAd` section to change this behavior:

* `SignOutFromProvider`: Set to `true` to also sign the user out of Microsoft Entra ID. Default value is `false`.
* `Prompt`: The `prompt` parameter of the sign-in request. Default value is `"select_account"`. Set to `"login"` to always ask for a password. Set to `""` to use the default behavior of Microsoft Entra ID.

## Documentation

* [Azure AD module user documentation](https://docs.virtocommerce.org/platform/user-guide/azure-ad/overview/)
* [REST API](https://virtostart-demo-admin.govirto.com/docs/index.html?urls.primaryName=VirtoCommerce.AzureAD)
* [Add Azure AD as SSO provider to Platform](https://docs.virtocommerce.org/platform/developer-guide/Fundamentals/Security/extensions/adding-azure-as-sso-provider)
* [Add Azure AD as SSO provider to Frontend](https://docs.virtocommerce.org/storefront/developer-guide/authentication/adding-sso-provider)
* [View on GitHub](https://github.com/VirtoCommerce/vc-module-azure-ad)

## References

* [Deployment](https://docs.virtocommerce.org/platform/developer-guide/Tutorials-and-How-tos/Tutorials/deploy-module-from-source-code/)
* [Installation](https://docs.virtocommerce.org/platform/user-guide/modules-installation/)
* [Home](https://virtocommerce.com)
* [Community](https://www.virtocommerce.org)
* [Download latest release](https://github.com/VirtoCommerce/vc-module-azure-ad/releases/latest)

## License

Copyright (c) Virto Solutions LTD.  All rights reserved.

Licensed under the Virto Commerce Open Software License (the "License"); you
may not use this file except in compliance with the License. You may
obtain a copy of the License at

http://virtocommerce.com/opensourcelicense

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
implied.
