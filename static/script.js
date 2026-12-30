const form = document.getElementById("search-form");
const input = document.getElementById("ip-input");
const submitButton = document.getElementById("submit-button");
const buttonLabel = submitButton.querySelector(".button-label");
const loading = document.getElementById("loading");
const content = document.getElementById("page-content");
const copyButton = document.getElementById("copy-button");

function setLoading(isLoading) {
    submitButton.disabled = isLoading;
    submitButton.classList.toggle("is-loading", isLoading);
    input.readOnly = isLoading;
    buttonLabel.textContent = isLoading ? "Checking..." : "Check IP";
    loading.hidden = !isLoading;
    content.hidden = isLoading;
}

// A disabled submit button also stops the Enter key from submitting again.
form.addEventListener("submit", () => setLoading(true));

// The browser can restore this page from its cache with the loading state still on.
window.addEventListener("pageshow", () => setLoading(false));

// The clipboard is only available on localhost and HTTPS pages.
if (copyButton && navigator.clipboard) {
    const copyLabel = document.getElementById("copy-label");
    copyButton.hidden = false;

    copyButton.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(document.getElementById("ip-address").textContent);
            copyLabel.textContent = "Copied";
        } catch {
            copyLabel.textContent = "Copy failed";
        }
        setTimeout(() => {
            copyLabel.textContent = "Copy IP";
        }, 2000);
    });
}
