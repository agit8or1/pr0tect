using System;
using System.Web;
using System.Threading;

// Static lab responses on an ephemeral IIS site. No filesystem or network operations.
public class LabHandler : IHttpHandler {
    public bool IsReusable { get { return false; } }
    public void ProcessRequest(HttpContext context) {
        var response = context.Response;
        var request = context.Request;
        response.TrySkipIisCustomErrors = true;
        response.SuppressFormsAuthenticationRedirect = true;
        response.ContentType = "application/octet-stream";
        switch (request.Path) {
            case "/_pr0tect_lab/ready": response.Write("web-workflows-v1"); return;
            case "/_pr0tect_lab/auth":
                response.StatusCode = 401;
                response.AppendHeader("WWW-Authenticate", "Bearer realm=\"lab\""); break;
            case "/_pr0tect_lab/redirect":
                response.StatusCode = 302;
                response.RedirectLocation = "/preview"; break;
            case "/_pr0tect_lab/cookies":
                response.AppendHeader("Set-Cookie", "a=1; HttpOnly");
                response.AppendHeader("Set-Cookie", "b=2; Secure"); break;
            case "/_pr0tect_lab/delay": Thread.Sleep(1000); break;
            case "/_pr0tect_lab/api":
            case "/_pr0tect_lab/upload":
                if (request.ContentLength > 262144) { response.StatusCode = 413; return; }
                request.InputStream.CopyTo(response.OutputStream); return;
            default: response.StatusCode = 404; return;
        }
        response.Write("lab response");
    }
}
