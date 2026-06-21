package techdetect

// Signatures is the technology detection database
var Signatures = []Signature{
	// ─────────── CMS ───────────
	{
		Name: "WordPress", Categories: []string{"CMS", "Blog"}, Implies: []string{"PHP"},
		URL: []string{"/wp-content/", "/wp-json/", "/wp-admin/", "/xmlrpc\\.php$"},
		Headers: map[string]string{"x-powered-by": "wordpress"},
		Cookies: map[string]string{"wordpress_": "", "wp-settings": ""},
		Meta:    map[string]string{"generator": "[Ww]ord[Pp]ress\\s*([\\d.]+)?"},
		HTML:    []string{"<!--\\s*WordPress", "<!--\\s*wp:", "wp-embed"},
		Body:    []string{"/wp-content/themes/", "/wp-content/plugins/", "/wp-includes/"},
		Version: []VersionRule{
			{Source: "meta", Pattern: "WordPress\\s*([\\d.]+)", Group: 1},
			{Source: "body", Pattern: "/wp-includes/js/wp-emoji-release\\.min\\.js\\?ver=([\\d.]+)", Group: 1},
		},
	},
	{
		Name: "Drupal", Categories: []string{"CMS"}, Implies: []string{"PHP"},
		Headers: map[string]string{"X-Drupal-Cache": ".", "X-Drupal-Dynamic-Cache": "."},
		Cookies: map[string]string{"Drupal.visitor": "", "has_js": ""},
		Meta:    map[string]string{"generator": "Drupal\\s*([\\d.]+)?"},
		URL:     []string{"/sites/default/", "/node/\\d+", "/user/\\d+"},
		Body:    []string{"/sites/default/files/", "Drupal.settings"},
		Version: []VersionRule{{Source: "meta", Pattern: "Drupal\\s*([\\d.]+)", Group: 1}},
	},
	{
		Name: "Joomla", Categories: []string{"CMS"}, Implies: []string{"PHP"},
		Meta:    map[string]string{"generator": "Joomla"},
		Headers: map[string]string{"x-content-encoded-by": "Joomla"},
		URL:     []string{"/components/", "/modules/", "/templates/"},
		Body:    []string{"/media/jui/", "/media/system/", "com_content"},
		Version: []VersionRule{{Source: "meta", Pattern: "Joomla!?\\s*([\\d.]+)", Group: 1}},
	},
	{
		Name: "Magento", Categories: []string{"CMS", "E-commerce"}, Implies: []string{"PHP"},
		Headers: map[string]string{"x-magento": ".", "x-magento-cache": "."},
		Cookies: map[string]string{"frontend": "", "admin": ""},
		URL:     []string{"/skin/", "/media/", "/static/version"},
		Body:    []string{"Mage\\.Cookies", "require\\.config\\(", "Magento_"},
		Version: []VersionRule{{Source: "body", Pattern: "Magento[,\\s]+([\\d.]+)", Group: 1}},
	},
	{
		Name: "Shopify", Categories: []string{"E-commerce", "CMS"},
		Cookies: map[string]string{"_shopify": "", "shopify": ""},
		Headers: map[string]string{"x-shopid": ".", "x-shopify-stage": "."},
		URL:     []string{"/cdn/shop/", ".myshopify\\.com"},
		Body:    []string{"Shopify\\.Analytics", "Shopify\\.Currency", "shopify-"},
	},
	{
		Name: "Ghost", Categories: []string{"CMS", "Blog"}, Implies: []string{"Node.js"},
		Meta:    map[string]string{"generator": "Ghost"},
		Headers: map[string]string{"x-powered-by": "Ghost"},
		Version: []VersionRule{{Source: "meta", Pattern: "Ghost\\s*([\\d.]+)", Group: 1}},
	},

	// ─────────── Frameworks ───────────
	{
		Name: "Laravel", Categories: []string{"Framework"}, Implies: []string{"PHP"},
		Cookies: map[string]string{"laravel_session": "", "XSRF-TOKEN": ""},
		Headers: map[string]string{"x-powered-by": "Laravel"},
		Body:    []string{"<meta\\s+name=\"csrf-token\"", "Laravel\\s*([\\d.]+)?"},
		Version: []VersionRule{{Source: "body", Pattern: "Laravel\\s*([\\d.]+)", Group: 1}},
	},
	{
		Name: "Symfony", Categories: []string{"Framework"}, Implies: []string{"PHP"},
		Cookies: map[string]string{"symfony": ""},
		Headers: map[string]string{"x-symfony": "."},
		Version: []VersionRule{{Source: "body", Pattern: "Symfony\\s*([\\d.]+)", Group: 1}},
	},
	{
		Name: "Django", Categories: []string{"Framework"}, Implies: []string{"Python"},
		Cookies: map[string]string{"csrftoken": "", "sessionid": ""},
		Headers: map[string]string{"x-frame-options": "SAMEORIGIN"},
		Body:    []string{"csrfmiddlewaretoken"},
	},
	{
		Name: "Ruby on Rails", Categories: []string{"Framework"}, Implies: []string{"Ruby"},
		Headers: map[string]string{"x-powered-by": "Phusion|Puma", "x-request-id": "."},
		Cookies: map[string]string{"_session": "", "_rails": ""},
		Body:    []string{"csrf-param", "csrf-token"},
	},
	{
		Name: "ASP.NET", Categories: []string{"Framework"},
		Headers: map[string]string{"x-powered-by": "ASP\\.NET", "x-aspnet-version": "."},
		Cookies: map[string]string{"ASP.NET_SessionId": "", "ASPSESSIONID": "", ".ASPXAUTH": ""},
		Body:    []string{"__VIEWSTATE", "__EVENTVALIDATION"},
	},
	{
		Name: "Express.js", Categories: []string{"Framework"}, Implies: []string{"Node.js"},
		Headers: map[string]string{"x-powered-by": "Express"},
		Version: []VersionRule{{Source: "headers", Pattern: "Express[\\s.]*([\\d.]+)", Group: 1}},
	},
	{
		Name: "Next.js", Categories: []string{"Framework", "Static Site Generator"},
		Implies: []string{"Node.js", "React"},
		Headers: map[string]string{"x-powered-by": "Next\\.js"},
		Body:    []string{"__NEXT_DATA__", "/_next/static/"},
		Version: []VersionRule{{Source: "body", Pattern: "__NEXT_DATA__[^}]*\"version\":\"([\\d.]+)\"", Group: 1}},
	},
	{
		Name: "Vue.js", Categories: []string{"JavaScript Framework"},
		Body: []string{"vue\\.[a-z]+\\.js", "Vue\\.component", "createApp\\("},
		HTML: []string{"v-bind", "v-model", "v-if", "v-for"},
	},
	{
		Name: "React", Categories: []string{"JavaScript Framework"},
		Body: []string{"react\\.js", "react\\.min\\.js", "React\\.createElement"},
		HTML: []string{"data-reactroot", "data-reactid"},
	},
	{
		Name: "Angular", Categories: []string{"JavaScript Framework"},
		Body: []string{"angular\\.js", "angular\\.min\\.js", "ng-app", "ng-version"},
		HTML: []string{"ng-app", "ng-controller"},
	},

	// ─────────── Server-side Languages ───────────
	{
		Name: "PHP", Categories: []string{"Programming Language"},
		Headers: map[string]string{"x-powered-by": "PHP", "x-php-version": "."},
		Cookies: map[string]string{"PHPSESSID": ""},
		URL:     []string{".php$"},
		Version: []VersionRule{{Source: "headers", Pattern: "PHP[/\\s]*([\\d.]+)", Group: 1}},
	},
	{
		Name: "Python", Categories: []string{"Programming Language"},
		Headers: map[string]string{"server": "Python", "x-powered-by": "Python"},
	},

	// ─────────── Web Servers ───────────
	{
		Name: "Apache HTTP Server", Categories: []string{"Web Server"},
		Headers: map[string]string{"server": "^Apache"},
		Version: []VersionRule{{Source: "headers", Pattern: "Apache[/\\s]*([\\d.]+)", Group: 1}},
	},
	{
		Name: "Nginx", Categories: []string{"Web Server"},
		Headers: map[string]string{"server": "^nginx"},
		Version: []VersionRule{{Source: "headers", Pattern: "nginx[/\\s]*([\\d.]+)", Group: 1}},
	},
	{
		Name: "Microsoft IIS", Categories: []string{"Web Server"},
		Headers: map[string]string{"server": "^Microsoft-IIS"},
		Version: []VersionRule{{Source: "headers", Pattern: "Microsoft-IIS[/\\s]*([\\d.]+)", Group: 1}},
	},
	{
		Name: "LiteSpeed", Categories: []string{"Web Server"},
		Headers: map[string]string{"server": "LiteSpeed"},
	},
	{
		Name: "Apache Tomcat", Categories: []string{"Web Server"}, Implies: []string{"Java"},
		Headers: map[string]string{"server": "Apache.*Tomcat|Tomcat"},
		Cookies: map[string]string{"JSESSIONID": ""},
	},

	// ─────────── CDN / WAF ───────────
	{
		Name: "Cloudflare", Categories: []string{"CDN", "WAF", "Security"},
		Headers: map[string]string{"cf-ray": ".", "cf-cache-status": ".", "server": "cloudflare"},
		Cookies: map[string]string{"__cfduid": "", "__cf_bm": ""},
	},
	{
		Name: "CloudFront", Categories: []string{"CDN"},
		Headers: map[string]string{"x-amz-cf-id": ".", "x-amz-cf-pop": "."},
	},
	{
		Name: "Akamai", Categories: []string{"CDN", "WAF"},
		Headers: map[string]string{"x-akamai-": ".", "x-akamai-config": "."},
	},
	{
		Name: "Fastly", Categories: []string{"CDN"},
		Headers: map[string]string{"x-fastly-request": ".", "x-served-by": "cache-"},
	},
	{
		Name: "Varnish", Categories: []string{"CDN", "Caching"},
		Headers: map[string]string{"via": "varnish", "x-varnish": ".", "x-cache": "HIT|MISS"},
	},

	// ─────────── Analytics ───────────
	{
		Name: "Google Analytics", Categories: []string{"Analytics"},
		URL:  []string{"google-analytics\\.com/analytics\\.js"},
		HTML: []string{"ga\\('create',\\s*'UA-", "ga\\('config',\\s*'G-", "gtag\\('config',\\s*'"},
		Body: []string{"google-analytics\\.com/analytics\\.js", "googletagmanager\\.com/gtag/js"},
	},
	{
		Name: "Meta Pixel", Categories: []string{"Analytics", "Advertising"},
		HTML: []string{"fbq\\(", "facebook\\.com/tr\\?"},
		Body: []string{"connect\\.facebook\\.net/\\w+/fbevents\\.js"},
	},
	{
		Name: "Hotjar", Categories: []string{"Analytics"},
		HTML: []string{"hotjar", "hj\\("},
		Body: []string{"static\\.hotjar\\.com/c/hotjar-"},
	},

	// ─────────── JS Libraries ───────────
	{
		Name: "jQuery", Categories: []string{"JavaScript Library"},
		URL:  []string{"jquery[.-]([\\d.]+)\\.min\\.js", "jquery\\.min\\.js"},
		Body: []string{"jquery[.-]([\\d.]+)\\.min\\.js"},
		HTML: []string{"jQuery\\(|jQuery\\.|jQuery"},
		Version: []VersionRule{
			{Source: "url", Pattern: "jquery[.-]([\\d.]+)\\.min\\.js", Group: 1},
			{Source: "body", Pattern: "jquery[.-]([\\d.]+)\\.min\\.js", Group: 1},
		},
	},
	{
		Name: "Bootstrap", Categories: []string{"CSS Framework"},
		URL:  []string{"bootstrap[.-]([\\d.]+)\\.min\\.js", "bootstrap\\.min\\.js"},
		Body: []string{"bootstrap@([\\d.]+)", "cdn\\.jsdelivr\\.net/npm/bootstrap@([\\d.]+)"},
		HTML: []string{"class=\"navbar", "col-md-", "class=\"[^\"]*\\bcontainer\\b"},
		Version: []VersionRule{
			{Source: "url", Pattern: "bootstrap[.-]([\\d.]+)\\.min\\.js", Group: 1},
			{Source: "body", Pattern: "bootstrap@([\\d.]+)", Group: 1},
		},
	},
	{
		Name: "Font Awesome", Categories: []string{"Font"},
		URL:  []string{"font-awesome", "fontawesome"},
		Body: []string{"fa-", "font-awesome/", "fontawesome/"},
		HTML: []string{"class=\"[^\"]*\\bfa\\b"},
	},
	{
		Name: "Alpine.js", Categories: []string{"JavaScript Framework"},
		URL:  []string{"alpinejs", "alpine\\.min\\.js"},
		HTML: []string{"x-data", "x-init", "x-on:", "x-bind:"},
	},
	{
		Name: "HTMX", Categories: []string{"JavaScript Library"},
		URL:  []string{"htmx", "htmx\\.min\\.js"},
		HTML: []string{"hx-get", "hx-post", "hx-trigger", "hx-target"},
	},

	// ─────────── E-commerce ───────────
	{
		Name: "WooCommerce", Categories: []string{"E-commerce"}, Implies: []string{"WordPress"},
		Cookies: map[string]string{"woocommerce": ""},
		Body:    []string{"woocommerce", "wc-", "add-to-cart"},
		URL:     []string{"/cart/", "/checkout/", "/product/", "/shop/"},
	},

	// ─────────── Security ───────────
	{
		Name: "reCAPTCHA", Categories: []string{"Security"},
		URL:  []string{"recaptcha/api\\.js", "recaptcha\\.net"},
		Body: []string{"google\\.com/recaptcha", "recaptcha\\.net"},
	},

	// ─────────── Misc ───────────
	{
		Name: "Google Fonts", Categories: []string{"Font"},
		URL:  []string{"fonts\\.googleapis\\.com", "fonts\\.gstatic\\.com"},
		Body: []string{"fonts\\.googleapis\\.com", "fonts\\.gstatic\\.com"},
	},
	{
		Name: "Stripe", Categories: []string{"Payment"},
		Body: []string{"stripe\\.com", "Stripe\\.js", "Stripe\\.setPublishableKey"},
	},
	{
		Name: "cPanel", Categories: []string{"Control Panel"},
		Body:    []string{"cPanel", "cpanel"},
		URL:     []string{"/cpanel/", ":2083"},
		Headers: map[string]string{"server": "cPanel"},
	},
	{
		Name: "Node.js", Categories: []string{"Programming Language", "Runtime"},
		Headers: map[string]string{"x-powered-by": "Node\\.js", "server": "Node\\.js"},
	},
}
