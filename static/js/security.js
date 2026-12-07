
// =====================================
// CRYPTOVAULT - ADVANCED SECURITY TOOLS
// =====================================


// 1. Secure Password Generator

const lengthSlider = document.getElementById(
    "password-length"
);

const lengthValue = document.getElementById(
    "length-value"
);

const generatedPassword = document.getElementById(
    "generated-password"
);

const generatorStatus = document.getElementById(
    "generator-status"
);

const generateButton = document.getElementById(
    "generate-password"
);

const copyButton = document.getElementById(
    "copy-password"
);


// Cryptographically secure random password

function generateSecurePassword(length) {

    const charset =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ" +
        "abcdefghijklmnopqrstuvwxyz" +
        "0123456789" +
        "!@#$%^&*()-_=+?";

    let password = "";

    const limit =
        256 - (256 % charset.length);

    while (password.length < length) {

        const bytes = new Uint8Array(64);

        window.crypto.getRandomValues(bytes);

        for (const value of bytes) {

            if (value >= limit) {
                continue;
            }

            password += charset[
                value % charset.length
            ];

            if (password.length === length) {
                break;
            }

        }

    }

    return password;

}


if (lengthSlider && lengthValue) {

    lengthSlider.addEventListener("input", () => {

        lengthValue.textContent =
            lengthSlider.value;

    });

}


if (generateButton && generatedPassword) {

    generateButton.addEventListener("click", () => {

        try {

            const length = Number(
                lengthSlider.value
            );

            if (
                !Number.isInteger(length) ||
                length < 16 ||
                length > 64
            ) {

                throw new Error("Invalid length");

            }

            generatedPassword.value =
                generateSecurePassword(length);

            generatorStatus.textContent =
                "Random password generated successfully.";

            generatorStatus.style.color = "#4ade80";

        } catch (error) {

            generatorStatus.textContent =
                "Secure password generation is unavailable.";

            generatorStatus.style.color = "#f87171";

        }

    });

}


if (copyButton && generatedPassword) {

    copyButton.addEventListener("click", async () => {

        if (!generatedPassword.value) {

            generatorStatus.textContent =
                "Generate a password first.";

            return;

        }

        try {

            await navigator.clipboard.writeText(
                generatedPassword.value
            );

            generatorStatus.textContent =
                "Password copied to clipboard.";

            generatorStatus.style.color = "#4ade80";

        } catch (error) {

            generatedPassword.select();

            generatorStatus.textContent =
                "Press Ctrl+C to copy manually.";

        }

    });

}


// 2. SHA-256 File Integrity Checker

const hashFile = document.getElementById(
    "hash-file"
);

const hashOutput = document.getElementById(
    "hash-output"
);

const calculateButton = document.getElementById(
    "calculate-hash"
);

const compareButton = document.getElementById(
    "compare-hash"
);

const expectedHash = document.getElementById(
    "expected-hash"
);

const hashStatus = document.getElementById(
    "hash-status"
);

let hashRun = 0;


if (hashFile && hashOutput) {

    hashFile.addEventListener("change", () => {

        hashRun++;

        hashOutput.value = "";

        hashStatus.textContent = "";

    });

}


if (expectedHash && hashStatus) {

    expectedHash.addEventListener("input", () => {

        hashStatus.textContent = "";

    });

}


if (calculateButton && hashFile) {

    calculateButton.addEventListener(
        "click", async () => {

            const currentRun = ++hashRun;

            const file = hashFile.files[0];

            hashOutput.value = "";

            if (!file) {

                hashStatus.textContent =
                    "Please select a file.";

                hashStatus.style.color = "#f87171";

                return;

            }

            if (file.size > 16 * 1024 * 1024) {

                hashStatus.textContent =
                    "Maximum file size is 16 MB.";

                hashStatus.style.color = "#f87171";

                return;

            }

            try {

                hashStatus.textContent =
                    "Calculating SHA-256...";

                const buffer = await file.arrayBuffer();

                const digest = await crypto.subtle.digest(
                    "SHA-256",
                    buffer
                );

                const result = Array.from(
                    new Uint8Array(digest)
                ).map(byte => {

                    return byte.toString(16)
                        .padStart(2, "0");

                }).join("");

                if (currentRun !== hashRun) {
                    return;
                }

                hashOutput.value = result;

                hashStatus.textContent =
                    "SHA-256 calculated successfully.";

                hashStatus.style.color = "#4ade80";

            } catch (error) {

                if (currentRun !== hashRun) {
                    return;
                }

                hashStatus.textContent =
                    "Unable to calculate the file hash.";

                hashStatus.style.color = "#f87171";

            }

        }
    );

}


if (compareButton && expectedHash) {

    compareButton.addEventListener("click", () => {

        const calculated = hashOutput.value
            .trim()
            .toLowerCase();

        const expected = expectedHash.value
            .trim()
            .toLowerCase();

        if (!/^[a-f0-9]{64}$/.test(calculated)) {

            hashStatus.textContent =
                "Calculate the file hash first.";

            hashStatus.style.color = "#f87171";

            return;

        }

        if (!/^[a-f0-9]{64}$/.test(expected)) {

            hashStatus.textContent =
                "Enter a valid 64-character SHA-256 hash.";

            hashStatus.style.color = "#f87171";

            return;

        }

        if (calculated === expected) {

            hashStatus.textContent =
                "MATCH: File matches the expected checksum.";

            hashStatus.style.color = "#4ade80";

        } else {

            hashStatus.textContent =
                "MISMATCH: File content differs.";

            hashStatus.style.color = "#f87171";

        }

    });

}


// 3. Show / Hide Password

document.querySelectorAll(
    'input[type="password"]'
).forEach(input => {

    const toggle = document.createElement("button");

    toggle.type = "button";

    toggle.className = "password-toggle";

    toggle.textContent = "Show Password";

    toggle.setAttribute("aria-pressed", "false");

    input.insertAdjacentElement(
        "afterend",
        toggle
    );

    toggle.addEventListener("click", () => {

        const visible = input.type === "text";

        input.type = visible ? "password" : "text";

        toggle.textContent = visible
            ? "Show Password"
            : "Hide Password";

        toggle.setAttribute(
            "aria-pressed",
            String(!visible)
        );

    });

});


// 4. Drag and Drop File Upload

document.querySelectorAll(
    ".upload-area"
).forEach(area => {

    const input = area.querySelector(
        'input[type="file"]'
    );

    if (!input) {
        return;
    }

    const message = document.createElement("p");

    message.className = "drop-message";

    message.textContent =
        "Drag and drop your file here";

    area.appendChild(message);


    area.addEventListener("dragover", event => {

        event.preventDefault();

        area.classList.add("drag-active");

    });


    area.addEventListener("dragleave", () => {

        area.classList.remove("drag-active");

    });


    area.addEventListener("drop", event => {

        event.preventDefault();

        area.classList.remove("drag-active");

        const files = event.dataTransfer.files;

        if (files.length !== 1) {

            message.textContent =
                "Please select one file at a time.";

            return;

        }

        if (
            input.accept === ".enc" &&
            !files[0].name.toLowerCase().endsWith(".enc")
        ) {

            message.textContent =
                "Please select a .enc file.";

            return;

        }

        try {

            input.files = files;

            input.dispatchEvent(
                new Event("change", {
                    bubbles: true
                })
            );

        } catch (error) {

            message.textContent =
                "Please use the file selection button.";

        }

    });


    input.addEventListener("change", () => {

        message.textContent = input.files.length

            ? "Selected: " + input.files[0].name

            : "Drag and drop your file here";

    });

});
