// Tailwind v3 config for templates/login.html. Rebuild static/css/login.css with the command in web/README.md.
module.exports = {
  "darkMode": "class",
  "theme": {
    "extend": {
      "colors": {
        "inverse-surface": "#efdcfb",
        "on-primary-container": "#006a71",
        "tertiary-fixed-dim": "#d3beeb",
        "surface-container-lowest": "#14091f",
        "on-error-container": "#ffdad6",
        "primary-container": "#00f2ff",
        "outline": "#849495",
        "on-background": "#efdcfb",
        "on-tertiary": "#38294d",
        "on-primary": "#00363a",
        "primary": "#e1fdff",
        "on-tertiary-fixed": "#231437",
        "background": "#190e24",
        "on-secondary-fixed-variant": "#840076",
        "inverse-primary": "#00696f",
        "inverse-on-surface": "#382b43",
        "secondary-fixed-dim": "#fface8",
        "on-primary-fixed-variant": "#004f54",
        "on-tertiary-fixed-variant": "#4f4065",
        "primary-fixed-dim": "#00dbe7",
        "on-secondary-container": "#520049",
        "error-container": "#93000a",
        "surface-container-high": "#31253c",
        "surface-container-highest": "#3c3048",
        "surface-container": "#261b31",
        "secondary": "#fface8",
        "on-primary-fixed": "#002022",
        "tertiary": "#fdf5ff",
        "primary-fixed": "#74f5ff",
        "on-error": "#690005",
        "surface": "#190e24",
        "on-surface": "#efdcfb",
        "on-tertiary-container": "#695880",
        "tertiary-container": "#e8d3ff",
        "on-secondary": "#5e0053",
        "surface-variant": "#3c3048",
        "secondary-container": "#ff24e4",
        "secondary-fixed": "#ffd7f0",
        "outline-variant": "#3a494b",
        "surface-dim": "#190e24",
        "surface-container-low": "#22172d",
        "error": "#ffb4ab",
        "surface-bright": "#41344c",
        "tertiary-fixed": "#eddcff",
        "on-secondary-fixed": "#3a0033",
        "surface-tint": "#00dbe7",
        "on-surface-variant": "#b9cacb"
      },
      "borderRadius": {
        "DEFAULT": "0.125rem",
        "lg": "0.25rem",
        "xl": "0.5rem",
        "full": "0.75rem"
      },
      "spacing": {
        "gutter": "24px",
        "base": "4px",
        "margin-desktop": "48px",
        "sm": "16px",
        "xs": "8px",
        "md": "24px",
        "margin-mobile": "16px",
        "lg": "40px",
        "xl": "64px"
      },
      "fontFamily": {
        "body-lg": [
          "Inter"
        ],
        "display-lg-mobile": [
          "Geist"
        ],
        "headline-md": [
          "Geist"
        ],
        "display-lg": [
          "Geist"
        ],
        "label-sm": [
          "JetBrains Mono"
        ],
        "body-md": [
          "Inter"
        ]
      },
      "fontSize": {
        "body-lg": [
          "18px",
          {
            "lineHeight": "28px",
            "fontWeight": "400"
          }
        ],
        "display-lg-mobile": [
          "32px",
          {
            "lineHeight": "40px",
            "letterSpacing": "-0.01em",
            "fontWeight": "700"
          }
        ],
        "headline-md": [
          "24px",
          {
            "lineHeight": "32px",
            "fontWeight": "600"
          }
        ],
        "display-lg": [
          "48px",
          {
            "lineHeight": "56px",
            "letterSpacing": "-0.02em",
            "fontWeight": "700"
          }
        ],
        "label-sm": [
          "10px",
          {
            "lineHeight": "14px",
            "letterSpacing": "0.15em",
            "fontWeight": "600"
          }
        ],
        "body-md": [
          "16px",
          {
            "lineHeight": "24px",
            "fontWeight": "400"
          }
        ]
      }
    }
  },
  "content": [
    "./templates/login.html"
  ],
  plugins: [require("@tailwindcss/forms"), require("@tailwindcss/container-queries")]
};
