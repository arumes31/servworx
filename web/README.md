# Login page styles

`templates/login.html` uses Tailwind CSS. The CSS is compiled once and served
locally from `static/css/login.css`, so the login page loads no third-party
scripts. Rebuild it after changing classes in `login.html`:

```bash
docker run --rm -v "$PWD:/src" -w /src node:24-alpine sh -c \
  "npm i --no-save --no-package-lock tailwindcss@3 @tailwindcss/forms @tailwindcss/container-queries && \
   npx tailwindcss -c web/tailwind.config.js -i web/login.src.css -o static/css/login.css --minify && rm -rf node_modules"
```

Fonts live in `static/fonts` (Inter, Geist, JetBrains Mono, Playfair Display
and a Material Symbols subset with only the icons the page uses, all from
Google Fonts under the SIL Open Font License / Apache 2.0).
