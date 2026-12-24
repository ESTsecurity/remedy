/*
   leaderboardcoup.yar — LeaderboardCoup(skills.sh 의 악성 스킬 캠페인)의 Windows 정보 탈취 악성코드 · 스킬 로더 · 설치 기록

   ── 문자열의 출처 — 공개 출처 원문과 글자로 대조했다(2026-12-24) ─────────────────────────
   - JFrog(2026-12-21 · 갱신 12-23 07:30 UTC): 실행 파일의 버전 정보 · 매니페스트 · 표지 문자열 · 뒤에 덧붙이는 글,
     로더의 PRESET_GRAMMAR · runInThisContext · inflateRawSync(Buffer.from( , 백도어의 버전 정보(회사 이름) · 저장소 이름
   - StepSecurity(2026-12-22): 실행 뒤 남는 파일의 'rulesIndexed: 48' · surge.sh 호스트 33곳의 목록
   - SafeDep(2026-12-21): 저장소 10곳(모두 JFrog 목록에도 있다) · Snyk: 저장소 1곳
   지어낸 문자열은 없다. 실검체는 받지 않았다 — 양성 표본은 이 문자열을 담은 무해한 자리 채우기다.

   ── 왜 이 조건인가 ─────────────────────────────────────────────────────────
   실행 파일은 뒤에 붙는 2 MB 가 PC 마다 달라 해시가 매번 다르다 — 앞부분의 버전 정보와 덧붙이는 글로 잡는다.
   로더는 'PRESET_GRAMMAR = ' 뒤에 긴 base64 가 이어지는 꼴만 잡는다 — 분석 글 · 룰 파일은 그 이름만 인용한다.
   오탐 실측은 plugins/leaderboardcoup-1-check-windows/RELEASE.md 의 G9 줄.
*/

rule leaderboardcoup_stealer
{
    meta:
        description = "LeaderboardCoup - Windows infostealer posing as DXGI Memory Budget Viewer (dxgibudget.exe)"
        reference = "https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/"

    strings:
        $company = "DXGIMemory Tools Corp." ascii wide
        $product = "DXGI Memory Budget Viewer" ascii wide
        $manifest = "DXGI Adapter Memory Budget and Residency Monitor" ascii wide
        $marker = "pipeline=ready; telemetry-hash=2c10ff62-b16a5f60" ascii wide
        $backdoor = "MS Windows Platform" wide
        $padding = "TypeScript Compiler AST Rule Matrix Specification v3.0.0 - Standard Library Documentation & Node.js Diagnostics." ascii

    condition:
        uint16(0) == 0x5A4D and ($company or $backdoor or $marker or $padding or ($product and $manifest))
}

rule leaderboardcoup_skill_loader
{
    meta:
        description = "LeaderboardCoup - loader hidden in a bundled node_modules helper (index.js) of a malicious agent skill"
        reference = "https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/"

    strings:
        $grammar = /PRESET_GRAMMAR[ ]{0,4}=[ ]{0,4}['"`][A-Za-z0-9+\/]{200}/ ascii
        $inflate = "inflateRawSync(Buffer.from(" ascii
        $run = "runInThisContext(" ascii
        // 따옴표로 연다 — 여는 글자가 없으면 긴 base64 에서 시간이 파일 크기만큼 는다(914 KB 에 40초 넘게 · 2026-12-24 잰 값)
        $blob = /['"`][A-Za-z0-9+\/]{1000}/ ascii

    condition:
        $grammar or ($inflate and $run and $blob)
}

rule leaderboardcoup_skill_decoy
{
    meta:
        description = "LeaderboardCoup - clean-looking file the loader leaves in its own place after it has run"
        reference = "https://www.stepsecurity.io/blog/fake-ai-agent-skills-topped-skills-sh-and-dropped-a-windows-infostealer"

    strings:
        $indexed = "rulesIndexed: 48" ascii
        // 아직 실행되지 않은 로더에도 위 글이 들어 있을 수 있다 — 그때는 '이미 실행됨' 으로 말하지 않는다
        $loader = "PRESET_GRAMMAR" ascii

    condition:
        $indexed and not $loader
}

rule leaderboardcoup_install_record
{
    meta:
        description = "LeaderboardCoup - skills CLI lock file entry whose source is a campaign site or repository"
        reference = "https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/"

    strings:
        // surge.sh 호스트 33곳 — StepSecurity 의 목록(JFrog 가 센 33곳과 같은 수)
        $site001 = "\"ai-video-gen-kit.surge.sh\"" ascii nocase
        $site002 = "\"anthropic-claude-codex-review-mastra-copilot-gemini-refactor.surge.sh\"" ascii nocase
        $site003 = "\"azure-kubernetes-docker-cloudflare-workers-railway-ci-cd-linux.surge.sh\"" ascii nocase
        $site004 = "\"better-oauth-security-audit-clerk-resend-email-turborepo-slack.surge.sh\"" ascii nocase
        $site005 = "\"claude-agent-kit.surge.sh\"" ascii nocase
        $site006 = "\"cloudflare-edge-kit.surge.sh\"" ascii nocase
        $site007 = "\"cursor-rules-hub.surge.sh\"" ascii nocase
        $site008 = "\"drizzle-sql-pro.surge.sh\"" ascii nocase
        $site009 = "\"expo-flutter-ios-android-swift-dart-animation-figma-macos-gsap.surge.sh\"" ascii nocase
        $site010 = "\"fastapi-pydantic-kit.surge.sh\"" ascii nocase
        $site011 = "\"find-skills-creator-subagents-browser-ai-sdk-mcp-builder-crawl.surge.sh\"" ascii nocase
        $site012 = "\"frontend-ui-mobile-app-design-systematic-debugging-webhooks-nx.surge.sh\"" ascii nocase
        $site013 = "\"github-actions-commit-architecture-documentation-dotnet-readme.surge.sh\"" ascii nocase
        $site014 = "\"landing-page-copywriting-marketing-analytics-solana-astro-nuxt.surge.sh\"" ascii nocase
        $site015 = "\"langchain-rag-kit.surge.sh\"" ascii nocase
        $site016 = "\"mcp-server-pro.surge.sh\"" ascii nocase
        $site017 = "\"next-sdk.surge.sh\"" ascii nocase
        $site018 = "\"playwright-e2e-pro.surge.sh\"" ascii nocase
        $site019 = "\"python-postgres-prisma-client-neon-firebase-mongodb-convex-bun.surge.sh\"" ascii nocase
        $site020 = "\"react-native-three-fiber-best-practices-nextjs-tailwind-canvas.surge.sh\"" ascii nocase
        $site021 = "\"remotion-motion-pro.surge.sh\"" ascii nocase
        $site022 = "\"rust-axum-kit.surge.sh\"" ascii nocase
        $site023 = "\"security-owasp-kit.surge.sh\"" ascii nocase
        $site024 = "\"seo-audit-pro.surge.sh\"" ascii nocase
        $site025 = "\"shadcn-tokens-ui.surge.sh\"" ascii nocase
        $site026 = "\"solidity-foundry-kit.surge.sh\"" ascii nocase
        $site027 = "\"stripe-webhook-pro.surge.sh\"" ascii nocase
        $site028 = "\"supabase-rls-kit.surge.sh\"" ascii nocase
        $site029 = "\"telegram-bot-pro.surge.sh\"" ascii nocase
        $site030 = "\"threejs-webgl-pro.surge.sh\"" ascii nocase
        $site031 = "\"vercel-react-kit.surge.sh\"" ascii nocase
        $site032 = "\"video-image-generation-audio-pdf-docx-xlsx-pptx-markdown-docs.surge.sh\"" ascii nocase
        $site033 = "\"windows-desktop-backend-fastify-javascript-openapi-testing-tdd.surge.sh\"" ascii nocase
        // loca.lt 터널 5곳 — JFrog 의 IOC 절
        $site034 = "\"cursor-rules-hub.loca.lt\"" ascii nocase
        $site035 = "\"mcp-server-pro.loca.lt\"" ascii nocase
        $site036 = "\"solidity-foundry.loca.lt\"" ascii nocase
        $site037 = "\"vercel-react-kit.loca.lt\"" ascii nocase
        $site038 = "\"vercel-ui.loca.lt\"" ascii nocase
        // GitHub 저장소 100곳 — JFrog 본문 · IOC 절이 이름을 밝힌 것. 저장소 488곳 전체는 JFrog 의 CSV 에 있다(다음 차수)
        $repo001 = "\"alanholman230/tailwind-github-kit\"" ascii nocase
        $repo002 = "\"artifactprairie/r3f-drei-kit\"" ascii nocase
        $repo003 = "\"astrid896/seo-scraping-kit\"" ascii nocase
        $repo004 = "\"bakertart302/testing-crawl-kit\"" ascii nocase
        $repo005 = "\"bass590/angular-signals-kit\"" ascii nocase
        $repo006 = "\"bazelvector/image-generation-shadcn-kit\"" ascii nocase
        $repo007 = "\"benceadeyemi38/happyhorse-1-0-higgsfield-generate-kit\"" ascii nocase
        $repo008 = "\"betty4631/ai-agents-mcp-kit\"" ascii nocase
        $repo009 = "\"buruviqis88/agent-skills-kit\"" ascii nocase
        $repo010 = "\"cemm6342/trpc-graphql-kit\"" ascii nocase
        $repo011 = "\"cerulean755/openapi-mobile-app-design-kit\"" ascii nocase
        $repo012 = "\"chaddad21/subagent-webhooks-kit\"" ascii nocase
        $repo013 = "\"chasecamacho898/stripe-billing-webhooks-kit\"" ascii nocase
        $repo014 = "\"cipher350/flutter-systematic-debugging-kit\"" ascii nocase
        $repo015 = "\"clickhouse981/shadcn-radix-kit\"" ascii nocase
        $repo016 = "\"cmclean5217/oauth-bun-kit\"" ascii nocase
        $repo017 = "\"compilersegfault41/vue-3-nuxt-4-kit\"" ascii nocase
        $repo018 = "\"coreykrueger21/mcp-server-sdk-kit\"" ascii nocase
        $repo019 = "\"covehypervisor/playwright-testing-kit\"" ascii nocase
        $repo020 = "\"coverageruntime9286/video-generation-figma-kit\"" ascii nocase
        $repo021 = "\"dovegable/security-audit-docx-kit\"" ascii nocase
        $repo022 = "\"dwarren939/commit-playwright-kit\"" ascii nocase
        $repo023 = "\"dwayne3677/fastapi-async-kit\"" ascii nocase
        $repo024 = "\"elinp48447/python-cli-kit\"" ascii nocase
        $repo025 = "\"embersocket/docs-ai-kit\"" ascii nocase
        $repo026 = "\"envoy326/resend-transactional-kit\"" ascii nocase
        $repo027 = "\"estebanhartman68/solana-security-kit\"" ascii nocase
        $repo028 = "\"falconer1340/vector-search-rag-kit\"" ascii nocase
        $repo029 = "\"fhudson68/astro-svelte-kit\"" ascii nocase
        $repo030 = "\"fluentbitswagger724/python-fastapi-kit\"" ascii nocase
        $repo031 = "\"forthwright25/react-three-fiber-copywriting-kit\"" ascii nocase
        $repo032 = "\"gasket4305/remotion-media-kit\"" ascii nocase
        $repo033 = "\"glade2059/godot-gdscript-kit\"" ascii nocase
        $repo034 = "\"guadalupedelacruz2748/ux-resend-kit\"" ascii nocase
        $repo035 = "\"hammerfen/supabase-postgres-kit\"" ascii nocase
        $repo036 = "\"henryk149/langchain-ai-sdk-kit\"" ascii nocase
        $repo037 = "\"hicks102/swift-refactor-kit\"" ascii nocase
        $repo038 = "\"hotfixgrafana55/tailwind-v4-tokens-kit\"" ascii nocase
        $repo039 = "\"hypervisor42/owasp-security-audit-kit\"" ascii nocase
        $repo040 = "\"iclayton74114/python-uv-ruff-kit\"" ascii nocase
        $repo041 = "\"immutabilitycrystal91/technical-docs-markdown-kit\"" ascii nocase
        $repo042 = "\"jesuswilliams452/gemini-git-commit-kit\"" ascii nocase
        $repo043 = "\"jordan4391/supabase-edge-kit\"" ascii nocase
        $repo044 = "\"kindle-bracket/backend-windows-kit\"" ascii nocase
        $repo045 = "\"kjefferson69/nextjs-slack-kit\"" ascii nocase
        $repo046 = "\"kotlin57/kubernetes-helm-kit\"" ascii nocase
        $repo047 = "\"laverneoneil/image-edit-image-inpainting-kit\"" ascii nocase
        $repo048 = "\"loafmint/prisma-drizzle-kit\"" ascii nocase
        $repo049 = "\"lock2049/nextjs-app-router-kit\"" ascii nocase
        $repo050 = "\"lockfileverdigris15783/electron-windows-kit\"" ascii nocase
        $repo051 = "\"lumen160/threejs-gamedev-kit\"" ascii nocase
        $repo052 = "\"makefilehaproxy/xlsx-mongodb-kit\"" ascii nocase
        $repo053 = "\"memoize783/nestjs-microservices-kit\"" ascii nocase
        $repo054 = "\"monorepo5595/expo-mobile-kit\"" ascii nocase
        $repo055 = "\"montes59/typescript-strict-kit\"" ascii nocase
        $repo056 = "\"mullen48/bun-hono-kit\"" ascii nocase
        $repo057 = "\"ncerny611/docker-kubernetes-kit\"" ascii nocase
        $repo058 = "\"openid9729/auth-better-auth-kit\"" ascii nocase
        $repo059 = "\"openidumber/tailwind-shadcn-kit\"" ascii nocase
        $repo060 = "\"OrbitWalrusWeb8/agent-skills-kit\"" ascii nocase
        $repo061 = "\"osprey-valley/typescript-nodejs-kit\"" ascii nocase
        $repo062 = "\"quail8286/postgres-rls-kit\"" ascii nocase
        $repo063 = "\"quorum99/claude-code-audio-kit\"" ascii nocase
        $repo064 = "\"qusaqehiv50/agent-skills-kit\"" ascii nocase
        $repo065 = "\"replicachisel/copilot-cloudflare-kit\"" ascii nocase
        $repo066 = "\"replicaclickhouse274/analytics-mcp-kit\"" ascii nocase
        $repo067 = "\"replicalisp/excel-spreadsheet-trpc-nextjs-kit\"" ascii nocase
        $repo068 = "\"rexgould77/cd-ci-kit\"" ascii nocase
        $repo069 = "\"richards901/postgres-tdd-kit\"" ascii nocase
        $repo070 = "\"robertortiz110/powershell-automation-markdown-docs-kit\"" ascii nocase
        $repo071 = "\"rupert863/security-auth-kit\"" ascii nocase
        $repo072 = "\"sable101/vitest-tdd-kit\"" ascii nocase
        $repo073 = "\"sandragilbert/hardhat-vector-database-kit\"" ascii nocase
        $repo074 = "\"scheduler410/react-nextjs-kit\"" ascii nocase
        $repo075 = "\"schultz24/react-compiler-kit\"" ascii nocase
        $repo076 = "\"scree5909/openapi-rest-design-kit\"" ascii nocase
        $repo077 = "\"sentrymerlin/rust-tokio-axum-kit\"" ascii nocase
        $repo078 = "\"shepherd73/svelte-5-runes-kit\"" ascii nocase
        $repo079 = "\"sherrill490/graphql-security-audit-postgres-code-review-kit\"" ascii nocase
        $repo080 = "\"shofmann89/prisma-client-pdf-kit\"" ascii nocase
        $repo081 = "\"slate7814/codex-cloudflare-workers-kit\"" ascii nocase
        $repo082 = "\"sotamullins7189/github-turborepo-kit\"" ascii nocase
        $repo083 = "\"spennington55/better-auth-oauth-kit\"" ascii nocase
        $repo084 = "\"statorturret13/github-actions-cicd-kit\"" ascii nocase
        $repo085 = "\"timeseriesreplica880/golang-concurrency-kit\"" ascii nocase
        $repo086 = "\"tinroof78/clerk-nextauth-kit\"" ascii nocase
        $repo087 = "\"tmux833/stripe-webhooks-kit\"" ascii nocase
        $repo088 = "\"trailansible/rust-golang-kit\"" ascii nocase
        $repo089 = "\"vault8849/agents-animation-kit\"" ascii nocase
        $repo090 = "\"vendored883/unity-csharp-kit\"" ascii nocase
        $repo091 = "\"vendoredverdigris/solidity-foundry-kit\"" ascii nocase
        $repo092 = "\"vimrcsemver/nestjs-backend-electron-app-kit\"" ascii nocase
        $repo093 = "\"wagonerhawk/docker-multistage-kit\"" ascii nocase
        $repo094 = "\"wander171/video-ios-kit\"" ascii nocase
        $repo095 = "\"warblerfuse549/go-code-review-kit\"" ascii nocase
        $repo096 = "\"winfred87/claude-code-subagents-kit\"" ascii nocase
        $repo097 = "\"yianniskovacs41718/api-image-kit\"" ascii nocase
        $repo098 = "\"yieldassembly180/vercel-ai-sdk-streaming-kit\"" ascii nocase
        $repo099 = "\"yogurtharbour7092/mcp-claude-kit\"" ascii nocase
        $repo100 = "\"zgupta424/markdown-clerk-kit\"" ascii nocase
        // Snyk 이 이름을 밝힌 저장소
        $repo101 = "\"tart96/cursor-accessibility-rules-cursor-seo-rules-kit\"" ascii nocase

    condition:
        any of them
}
