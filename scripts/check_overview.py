"""Check the static project page locally without a web server or public traffic."""

from pathlib import Path
from urllib.parse import unquote, urlparse

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("requestfailed", lambda request: errors.append(request.url))
        page.on(
            "console",
            lambda msg: errors.append(msg.text) if msg.type == "error" else None,
        )
        for theme in ("light", "dark"):
            page.emulate_media(color_scheme=theme)
            for width in (320, 390, 768, 1280, 1920):
                page.set_viewport_size({"width": width, "height": 800})
                page.goto((ROOT / "docs/index.html").as_uri())
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                )
                page.get_by_role("link", name="Tour", exact=True).click()
                assert page.url.endswith("#tour")
                assert page.locator("img").count() == 5
                for image in page.locator("img").all():
                    image.scroll_into_view_if_needed()
                    image.evaluate("img => img.decode()")
                    assert image.get_attribute("alt")
                for link in page.locator("a").all():
                    url = urlparse(link.evaluate("el => el.href"))
                    path = unquote(url.path)
                    if url.scheme == "file":
                        assert Path(path).is_file(), path
                    else:
                        assert url.scheme == "https" and url.netloc == "github.com"
                        if path != "/agit8or1/pr0tect":
                            base = "/agit8or1/pr0tect/blob/main/"
                            assert (
                                path.startswith(base)
                                and (ROOT / path[len(base) :]).is_file()
                            ), path
                assert not errors, errors
                print(theme, width, "OK")
        browser.close()


if __name__ == "__main__":
    main()
