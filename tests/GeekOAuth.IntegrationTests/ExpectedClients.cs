namespace GeekOAuth.IntegrationTests;

/// <summary>
/// Every application that can sign people in, with each address it may send them back to and everything it may ask for.
/// Written out in full and not derived from the seeds: a change here is a change to who can sign in and where they are sent.
/// </summary>
internal static class ExpectedClients
{
    public const string Summary = """
        content-writer-v3 | Content Writer V3 | public | implicit | ft:pkce
          back http://localhost:3000/auth/callback
          back https://content-writer-v3-git-main-jeff-martins-projects-66716453.vercel.app/auth/callback
          back https://content-writer-v3.vercel.app/auth/callback
          back https://content-writer.geekatyourspot.com/auth/callback
          out  http://localhost:3000/
          out  https://content-writer-v3-git-main-jeff-martins-projects-66716453.vercel.app/
          out  https://content-writer-v3.vercel.app/
          out  https://content-writer.geekatyourspot.com/
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:offline_access scp:openid scp:profile
        geek-admin | Geek Blog Admin | public | implicit | ft:pkce
          back http://localhost:3002/auth/callback
          back https://admin.geekatyourspot.com/auth/callback
          out  http://localhost:3002/
          out  https://admin.geekatyourspot.com/
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:offline_access scp:openid scp:profile
        geek-content-creator | Geek Content Creator | public | implicit | ft:pkce
          back http://localhost:3003/auth/callback
          back https://geek-content-creator.geekatyourspot.com/auth/callback
          back https://geek-content-creator.vercel.app/auth/callback
          out  http://localhost:3003/
          out  https://geek-content-creator.geekatyourspot.com/
          out  https://geek-content-creator.vercel.app/
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:offline_access scp:openid scp:profile
        geek-content-creator-v2 | Geek Content Creator v2 | public | implicit | ft:pkce
          back http://localhost:3004/auth/callback
          back https://content-creator-v2-git-main-jeff-martins-projects-66716453.vercel.app/auth/callback
          back https://content-creator-v2-jeff-martins-projects-66716453.vercel.app/auth/callback
          back https://content-creator-v2-phi.vercel.app/auth/callback
          back https://content-creator-v2.vercel.app/auth/callback
          out  http://localhost:3004/
          out  https://content-creator-v2-git-main-jeff-martins-projects-66716453.vercel.app/
          out  https://content-creator-v2-jeff-martins-projects-66716453.vercel.app/
          out  https://content-creator-v2-phi.vercel.app/
          out  https://content-creator-v2.vercel.app/
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:content-creator.manage scp:email scp:offline_access scp:openid scp:profile scp:roles
        geek-content-workflow | Geek Content Workflow | public | implicit | ft:pkce
          back http://localhost:3000/auth/callback
          back https://geek-content-workflow.vercel.app/auth/callback
          back https://geekcontentworkflow.geekatyourspot.com/auth/callback
          out  http://localhost:3000/
          out  https://geek-content-workflow.vercel.app/
          out  https://geekcontentworkflow.geekatyourspot.com/
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:offline_access scp:openid scp:profile
        geek-crawler | Geek-Crawler | public | implicit | ft:pkce
          back http://127.0.0.1:3000/auth/callback
          back http://127.0.0.1:3001/auth/callback
          back http://localhost:3000/auth/callback
          back http://localhost:3001/auth/callback
          back http://localhost:3005/auth/callback
          back https://geek-crawler.vercel.app/auth/callback
          out  http://127.0.0.1:3000/
          out  http://127.0.0.1:3001/
          out  http://localhost:3000/
          out  http://localhost:3001/
          out  http://localhost:3005/
          out  https://geek-crawler.vercel.app/
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:offline_access scp:openid scp:profile
        geek-image-generator | Geek Image Generator | public | implicit | ft:pkce
          back http://localhost:3000/auth/callback
          back https://geek-image-generator.geekatyourspot.com/auth/callback
          back https://image-generator.geekatyourspot.com/auth/callback
          out  http://localhost:3000/
          out  https://geek-image-generator.geekatyourspot.com/
          out  https://image-generator.geekatyourspot.com/
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:offline_access scp:openid scp:profile
        geek-hq | Geek-HQ (AI Employees) | public | implicit | ft:pkce | native
          back http://127.0.0.1/callback
          may  ept:authorization ept:end_session ept:revocation ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:geek-social-v2.manage scp:offline_access scp:openid scp:profile scp:roles
        geek-news-aggregator | Geek-News-Aggregator | public | implicit | ft:pkce
          back http://localhost:3012/api/auth/callback
          back https://geek-news.geekatyourspot.com/api/auth/callback
          out  http://localhost:3012/signed-out
          out  https://geek-news.geekatyourspot.com/signed-out
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:offline_access scp:openid scp:profile
        geek-reports | Geek Reports | public | implicit | ft:pkce
          back http://localhost:3005/auth/callback
          back https://geek-reports.vercel.app/auth/callback
          back https://reports.geekatyourspot.com/auth/callback
          out  http://localhost:3005/
          out  https://geek-reports.vercel.app/
          out  https://reports.geekatyourspot.com/
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:offline_access scp:openid scp:profile
        geek-seo-electron | Geek SEO Electron | public | implicit | ft:pkce
          back http://127.0.0.1
          out  http://127.0.0.1
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:devices.manage scp:email scp:offline_access scp:openid scp:profile
        geek-social | GeekSocial | confidential | implicit | ft:pkce
          back http://localhost:3006/api/auth/callback
          out  http://localhost:3006/signed-out
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:geeksocial.manage scp:offline_access scp:openid scp:profile scp:roles
        geek-social-desktop | GeekSocial for the Mac | public | implicit | ft:pkce | native
          back http://127.0.0.1/callback
          may  ept:authorization ept:end_session ept:revocation ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:geeksocial.manage scp:offline_access scp:openid scp:profile
        geek-social-v2 | Geek-Social-v2 | public | implicit | ft:pkce
          back http://localhost:3008/api/auth/callback
          back https://geek-social.geekatyourspot.com/api/auth/callback
          out  http://localhost:3008/signed-out
          out  https://geek-social.geekatyourspot.com/signed-out
          may  ept:authorization ept:end_session ept:revocation ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:geek-social-v2.manage scp:offline_access scp:openid scp:profile scp:roles
        geek-video | Geek-Video | public | implicit | ft:pkce
          back http://localhost:3009/api/auth/callback
          back https://geek-video.geekatyourspot.com/api/auth/callback
          out  http://localhost:3009/
          out  https://geek-video.geekatyourspot.com/
          may  ept:authorization ept:end_session ept:revocation ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:geek-video.manage scp:offline_access scp:openid scp:profile scp:roles
        geekcrm | Geek-CRM | public | implicit | ft:pkce
          back http://localhost:3007/auth/callback
          back https://geek-crm.geekatyourspot.com/auth/callback
          out  http://localhost:3007/signed-out
          out  https://geek-crm.geekatyourspot.com/signed-out
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:geekcrm.manage scp:offline_access scp:openid scp:profile
        geekseo | Geek SEO (Web) | public | implicit | ft:pkce
          back http://localhost:3000/auth/callback
          back https://seo.geekatyourspot.com/auth/callback
          out  http://localhost:3000/
          out  https://seo.geekatyourspot.com/
          may  ept:authorization ept:end_session ept:token gt:authorization_code gt:refresh_token rst:code scp:email scp:offline_access scp:openid scp:profile
        orderstack-catering | Geek-Cater | confidential | implicit | ft:pkce
          back http://staff.localhost:3000/api/auth/callback
          back https://geek-cater.geekatyourspot.com/api/auth/callback
          out  http://staff.localhost:3000/signed-out
          out  https://geek-cater.geekatyourspot.com/signed-out
          may  ept:authorization ept:end_session ept:revocation ept:token gt:authorization_code gt:refresh_token rst:code scp:catering.admin scp:catering.client scp:catering.demo scp:catering.driver scp:catering.kitchen scp:catering.sales scp:email scp:offline_access scp:openid scp:profile scp:roles

        """;

    /// <summary>The same summary without one client: each client starts at a line that is not indented.</summary>
    public static string Except(params string[] clientIds) =>
        string.Join('\n', Summary.Split('\n').Aggregate(
            (Kept: new List<string>(), Skipping: false),
            (state, line) =>
            {
                var skipping = line.StartsWith(' ') ? state.Skipping : clientIds.Any(id => line.StartsWith(id + " | ", StringComparison.Ordinal));
                if (!skipping) state.Kept.Add(line);
                return (state.Kept, skipping);
            }).Kept);
}
