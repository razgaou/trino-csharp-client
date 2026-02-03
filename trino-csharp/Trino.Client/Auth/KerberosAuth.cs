using System;
using System.Net.Http;

namespace Trino.Client.Auth
{
    /// <summary>
    /// Kerberos authentication details. Credential negotiation is handled by an injected HttpClientHandler.
    /// </summary>
    public class KerberosAuth : ITrinoAuth
    {
        /// <summary>
        /// Kerberos principal (e.g. user@REALM).
        /// </summary>
        public string Principal { get; set; }

        /// <summary>
        /// Path to the keytab file.
        /// </summary>
        public string KeytabPath { get; set; }

        public void AuthorizeAndValidate()
        {
            if (string.IsNullOrEmpty(Principal))
            {
                throw new ArgumentException("KerberosAuth: Principal property is null or empty");
            }

            if (string.IsNullOrEmpty(KeytabPath))
            {
                throw new ArgumentException("KerberosAuth: KeytabPath property is null or empty");
            }
        }

        /// <summary>
        /// Kerberos headers are added by the HttpClientHandler using SPNEGO/Negotiate.
        /// </summary>
        public void AddCredentialToRequest(HttpRequestMessage httpRequestMessage)
        {
            // No-op: credentials are negotiated by the HTTP handler (SPNEGO/Negotiate).
        }
    }
}
