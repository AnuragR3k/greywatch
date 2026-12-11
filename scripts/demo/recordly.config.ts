// Playwright config for rendering the Greywatch demo with Recordly's editor in
// renderer-only mode. scripts/record_demo.sh copies it into a Recordly checkout.
import { defineConfig } from "@playwright/test";
const port = 5191;
export default defineConfig({
	testDir: "./tests/ui",
	testMatch: /gw-.*\.spec\.ts/,
	outputDir: "test-results-gw",
	timeout: 1800000,
	use: {
		baseURL: `http://127.0.0.1:${port}`,
		viewport: { width: 1600, height: 1000 },
		launchOptions: {
			// Software WebGL/WebGPU so the compositor runs headless on any machine.
			...(process.env.DEMO_CHROME ? { executablePath: process.env.DEMO_CHROME } : {}),
			args: ["--enable-unsafe-webgpu", "--use-angle=swiftshader", "--enable-features=Vulkan", "--ignore-gpu-blocklist"],
		},
	},
	webServer: {
		env: {
			NODE_ENV: "development",
			RECORDLY_RENDERER_ONLY: "1",
			RECORDLY_UI_TEST_RUN: "1",
			RECORDLY_VITE_CACHE_DIR: `node_modules/.vite-ui-${port}`,
			VITE_SUPABASE_URL: "https://auth.recordly.test",
			VITE_SUPABASE_PUBLISHABLE_KEY: "sb_publishable_ui_test",
			VITE_OAUTH_FLOW_ID_REDIRECTS: "false",
		},
		command: `npx vite --host 127.0.0.1 --port ${port} --strictPort`,
		url: `http://127.0.0.1:${port}`,
		reuseExistingServer: true,
		timeout: 1800000,
	},
});
