// Renders the Greywatch capture through Recordly's editor: auto zooms from the
// recorded clicks, Recordly's cursor, a wallpaper frame, then Recordly's own
// exporter. scripts/record_demo.sh copies this into a Recordly checkout.
import fs from "node:fs";
import { test } from "@playwright/test";
import { installDesktopBridge, installDesktopBridgeOverrides } from "./bridge";

const telemetry = JSON.parse(fs.readFileSync("tests/ui/fixtures/greywatch-telemetry.json", "utf8"));

test("render", async ({ page }) => {
	page.on("pageerror", (e) => console.log("PAGEERROR", e.message));
	await installDesktopBridge(page, "greywatch.mp4");
	await installDesktopBridgeOverrides(
		page,
		(samples) => {
			window.electronAPI.getCurrentRecordingSession = async () => ({
				success: true,
				session: { videoPath: "/recordings/greywatch.mp4" },
			});
			window.electronAPI.getLocalMediaUrl = async () => ({
				success: true,
				url: `${location.origin}/tests/ui/fixtures/greywatch.mp4`,
			});
			window.electronAPI.getCursorTelemetry = async () => ({ success: true, samples });
			// Collect exported bytes in the page; the test copies them out.
			// Writes arrive at explicit positions (the MP4 muxer patches headers),
			// so keep each chunk with its offset and assemble on close.
			const w = window as unknown as {
				__gwChunks: { position: number; bytes: Uint8Array }[];
				__gwExport?: Blob;
				__gwExportName?: string;
			};
			w.__gwChunks = [];
			Object.assign(window.electronAPI, {
				openExportStream: async ({ extension }: { extension: string }) => {
					w.__gwChunks = [];
					return { success: true, streamId: "gw", tempPath: `/tmp/gw-export.${extension}` };
				},
				writeExportStreamChunk: async (_id: string, position: number, chunk: Uint8Array) => {
					w.__gwChunks.push({ position, bytes: new Uint8Array(chunk) });
					return { success: true };
				},
				closeExportStream: async (_id: string, options?: { abort?: boolean }) => {
					if (!options?.abort) {
						const size = Math.max(0, ...w.__gwChunks.map((c) => c.position + c.bytes.length));
						const out = new Uint8Array(size);
						for (const { position, bytes } of w.__gwChunks) out.set(bytes, position);
						w.__gwExport = new Blob([out]);
					}
					return { success: true, tempPath: "/tmp/gw-export" };
				},
				finalizeExportedVideo: async ({ fileName }: { fileName: string }) => {
					w.__gwExportName = fileName;
					document.documentElement.dataset.gwExported = "true";
					return { success: true, path: `/exports/${fileName}` };
				},
			});
		},
		telemetry.samples,
	);
	await page.goto("/?windowType=editor");
	await page.getByRole("button", { name: /Apply auto zooms/ }).click({ timeout: 60000 });
	await page.waitForTimeout(1500);
	const zooms = page.locator('[data-variant="zoom"]');
	console.log("zooms", await zooms.count());
	for (let i = 0; i < (await zooms.count()); i++) {
		const z = zooms.nth(i);
		console.log("zoom", await z.getAttribute("data-start-ms"), await z.getAttribute("data-end-ms"));
	}
	const setSlider = async (index: number, fraction: number) => {
		const box = (await page.getByRole("slider").nth(index).boundingBox())!;
		await page.mouse.click(box.x + box.width * fraction, box.y + box.height / 2);
	};
	const tiles = page.locator("button").filter({ has: page.locator("img") });
	await tiles.nth(Number(process.env.GW_WALLPAPER ?? 14)).click({ timeout: 10000 });
	await setSlider(0, Number(process.env.GW_PADDING ?? 0.3));
	await setSlider(3, Number(process.env.GW_RADIUS ?? 0.35));
	await page.waitForTimeout(1500);
	if (process.env.GW_PREVIEW) await page.screenshot({ path: process.env.GW_PREVIEW });
	await page.getByRole("button", { name: "Publish" }).click();
	await page.getByRole("row", { name: "Save to device" }).click({ timeout: 10000 });
	const format = process.env.GW_FORMAT ?? "MP4";
	await page.getByRole("dialog", { name: "Publish" }).getByText(format, { exact: true }).click();
	if (process.env.GW_RESOLUTION) await page.getByRole("dialog", { name: "Publish" }).getByText(process.env.GW_RESOLUTION, { exact: true }).click();
	if (process.env.GW_FPS) await page.getByRole("dialog", { name: "Publish" }).getByText(process.env.GW_FPS, { exact: true }).click();
	await page.waitForTimeout(500);
	const started = Date.now();
	await page.getByRole("button", { name: /Export (Video|GIF)/ }).click();
	await page.locator('html[data-gw-exported="true"]').waitFor({ timeout: 1_500_000 });
	console.log(`exported in ${((Date.now() - started) / 1000).toFixed(0)}s`);
	const name = await page.evaluate(() => (window as unknown as { __gwExportName: string }).__gwExportName);
	const size = await page.evaluate(() => (window as unknown as { __gwExport: Blob }).__gwExport.size);
	const out = fs.openSync(process.env.GW_OUT ?? name, "w");
	const step = 4 * 1024 * 1024;
	for (let offset = 0; offset < size; offset += step) {
		const b64 = await page.evaluate(
			async ([start, length]) => {
				const blob = (window as unknown as { __gwExport: Blob }).__gwExport.slice(start, start + length);
				const bytes = new Uint8Array(await blob.arrayBuffer());
				let text = "";
				for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
				return btoa(text);
			},
			[offset, step],
		);
		fs.writeSync(out, Buffer.from(b64, "base64"));
	}
	fs.closeSync(out);
	console.log("saved", name, size);
});
