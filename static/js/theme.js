
// CryptoVault Theme Manager

(function () {

    "use strict";

    const STORAGE_KEY = "cryptovault-theme";

    let savedTheme = null;

    try {

        savedTheme = localStorage.getItem(
            STORAGE_KEY
        );

    } catch (error) {

        savedTheme = null;

    }


    // Set default theme

    let currentTheme =
        savedTheme === "light"
            ? "light"
            : "dark";


    function applyTheme(theme, persist = true) {

        currentTheme =
            theme === "light"
                ? "light"
                : "dark";

        document.documentElement.setAttribute(
            "data-theme",
            currentTheme
        );

        if (persist) {

            try {

                localStorage.setItem(
                    STORAGE_KEY,
                    currentTheme
                );

            } catch (error) {

                // Theme still works without storage.

            }

        }

        updateButtons();

    }


    function updateButtons() {

        document.querySelectorAll(
            "[data-theme-toggle]"
        ).forEach(button => {

            const isLight =
                currentTheme === "light";

            button.textContent = isLight

                ? "☾ Dark Mode"

                : "☀ Light Mode";

            button.setAttribute(

                "aria-label",

                isLight

                    ? "Switch to dark mode"

                    : "Switch to light mode"

            );

        });

    }


    // Apply before rendering the page

    applyTheme(currentTheme, false);


    // Initialize after HTML loads

    document.addEventListener(
        "DOMContentLoaded", () => {

            document.querySelectorAll(
                "[data-theme-toggle]"
            ).forEach(button => {

                button.addEventListener(
                    "click", () => {

                        const nextTheme =
                            currentTheme === "dark"
                                ? "light"
                                : "dark";

                        applyTheme(nextTheme);

                    }
                );

            });

            updateButtons();


            // Render weekly chart values

            document.querySelectorAll(
                ".chart-bar[data-height]"
            ).forEach(bar => {

                const height = Number(
                    bar.dataset.height
                );

                if (Number.isFinite(height)) {

                    bar.style.height =

                        Math.max(
                            0,
                            Math.min(100, height)
                        ) + "%";

                }

            });

        }
    );

})();
