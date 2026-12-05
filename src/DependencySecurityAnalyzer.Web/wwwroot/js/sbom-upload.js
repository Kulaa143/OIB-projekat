// Client-side convenience checks for the SBOM upload form.
// These checks only improve the user experience; the server validates everything again.
document.addEventListener("DOMContentLoaded", function () {
    var form = document.getElementById("sbomUploadForm");
    if (!form) {
        return;
    }

    var fileInput = document.getElementById("file");
    var errorBox = document.getElementById("fileClientError");
    var button = document.getElementById("uploadButton");
    var spinner = document.getElementById("uploadSpinner");
    var buttonText = document.getElementById("uploadButtonText");
    var maxBytes = parseInt(form.getAttribute("data-max-bytes"), 10);

    function showFileError(message) {
        errorBox.textContent = message; // textContent: never interpreted as HTML
        fileInput.classList.add("is-invalid");
    }

    fileInput.addEventListener("change", function () {
        fileInput.classList.remove("is-invalid");
        errorBox.textContent = "";
    });

    form.addEventListener("submit", function (event) {
        var file = fileInput.files && fileInput.files[0];

        if (file && file.size > maxBytes) {
            event.preventDefault();
            showFileError("The file is too large. Maximum allowed size is " + (maxBytes / (1024 * 1024)).toFixed(1) + " MB.");
            return;
        }

        if (file && !file.name.toLowerCase().endsWith(".json")) {
            event.preventDefault();
            showFileError("Only CycloneDX JSON files (.json) are supported.");
            return;
        }

        // Loading state: prevent double submission.
        button.disabled = true;
        spinner.classList.remove("d-none");
        buttonText.textContent = "Uploading and validating...";
    });
});
