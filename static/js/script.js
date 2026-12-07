
const password = document.getElementById("password");
const bar = document.getElementById("strength-bar");
const text = document.getElementById("strength-text");

if (password && bar && text) {

    password.addEventListener("input", function () {

        const value = password.value;

        let score = 0;

        if (value.length >= 12) score++;
        if (value.length >= 16) score++;
        if (/[A-Z]/.test(value)) score++;
        if (/[a-z]/.test(value)) score++;
        if (/[0-9]/.test(value)) score++;
        if (/[^A-Za-z0-9]/.test(value)) score++;

        bar.style.width = (score / 6 * 100) + "%";

        if (value.length === 0) {

            bar.style.width = "0%";
            text.textContent = "";

        } else if (value.length < 12 || score <= 2) {

            bar.style.background = "#ef4444";
            text.textContent = "Weak Password";
            text.style.color = "#ef4444";

        } else if (score <= 4) {

            bar.style.background = "#eab308";
            text.textContent = "Medium Password";
            text.style.color = "#eab308";

        } else {

            bar.style.background = "#22c55e";
            text.textContent = "Strong Password (estimated)";
            text.style.color = "#22c55e";

        }

    });

}
