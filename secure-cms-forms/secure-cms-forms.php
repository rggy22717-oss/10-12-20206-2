<?php
/**
 * Plugin Name: Secure CMS Forms — учебный модуль
 * Description: Учебная защищённая форма WordPress: nonce/CSRF, серверная валидация, honeypot, ограничение частоты и опциональная проверка Google reCAPTCHA v2.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * License: GPL-2.0-or-later
 * Text Domain: secure-cms-forms
 */
if (!defined('ABSPATH')) { exit; }

final class SCF_Secure_Forms {
    const VERSION = '1.0.0';
    const OPTION = 'scf_secure_forms_options';
    const NONCE_ACTION = 'scf_submit_form';
    const RATE_PREFIX = 'scf_rate_';

    public static function init(): void {
        add_shortcode('secure_cms_form', [__CLASS__, 'render_form']);
        add_action('admin_menu', [__CLASS__, 'admin_menu']);
        add_action('admin_init', [__CLASS__, 'register_settings']);
        add_action('admin_post_nopriv_scf_submit', [__CLASS__, 'handle_submit']);
        add_action('admin_post_scf_submit', [__CLASS__, 'handle_submit']);
    }

    public static function activate(): void {
        if (!get_option(self::OPTION)) {
            add_option(self::OPTION, ['captcha_site_key' => '', 'captcha_secret_key' => '', 'notify_email' => get_option('admin_email')]);
        }
    }

    private static function options(): array {
        $saved = get_option(self::OPTION, []);
        return wp_parse_args(is_array($saved) ? $saved : [], [
            'captcha_site_key' => '', 'captcha_secret_key' => '', 'notify_email' => get_option('admin_email')
        ]);
    }

    public static function render_form(): string {
        $opts = self::options();
        $status = isset($_GET['scf_status']) ? sanitize_key(wp_unslash($_GET['scf_status'])) : '';
        $message = '';
        if ($status === 'success') {
            $message = '<p class="scf-notice scf-success" role="status">Форма успешно отправлена. Спасибо!</p>';
        } elseif ($status === 'invalid') {
            $message = '<p class="scf-notice scf-error" role="alert">Проверьте обязательные поля и формат электронной почты.</p>';
        } elseif ($status === 'security') {
            $message = '<p class="scf-notice scf-error" role="alert">Не удалось подтвердить запрос. Обновите страницу и попробуйте снова.</p>';
        } elseif ($status === 'captcha') {
            $message = '<p class="scf-notice scf-error" role="alert">Не пройдена проверка CAPTCHA. Повторите попытку.</p>';
        } elseif ($status === 'limit') {
            $message = '<p class="scf-notice scf-error" role="alert">Слишком много отправок. Попробуйте позднее.</p>';
        } elseif ($status === 'mail') {
            $message = '<p class="scf-notice scf-error" role="alert">Не удалось отправить уведомление. Повторите попытку позднее.</p>';
        }
        ob_start();
        echo $message; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- fixed internal HTML strings only.
        ?>
        <form class="scf-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" novalidate>
            <input type="hidden" name="action" value="scf_submit">
            <?php wp_nonce_field(self::NONCE_ACTION, 'scf_nonce'); ?>
            <p><label for="scf_name">Имя <span aria-hidden="true">*</span></label>
            <input id="scf_name" name="scf_name" type="text" maxlength="80" required autocomplete="name"></p>
            <p><label for="scf_email">Электронная почта <span aria-hidden="true">*</span></label>
            <input id="scf_email" name="scf_email" type="email" maxlength="254" required autocomplete="email"></p>
            <p><label for="scf_message">Сообщение <span aria-hidden="true">*</span></label>
            <textarea id="scf_message" name="scf_message" rows="5" maxlength="2000" required></textarea></p>
            <div class="scf-honeypot" aria-hidden="true">
                <label for="scf_company">Не заполняйте это поле</label>
                <input id="scf_company" name="scf_company" type="text" tabindex="-1" autocomplete="off">
            </div>
            <?php if (!empty($opts['captcha_site_key']) && !empty($opts['captcha_secret_key'])) : ?>
                <div class="g-recaptcha" data-sitekey="<?php echo esc_attr($opts['captcha_site_key']); ?>"></div>
                <script src="https://www.google.com/recaptcha/api.js" async defer></script>
            <?php endif; ?>
            <p><button type="submit">Отправить сообщение</button></p>
        </form>
        <style>
        .scf-form{max-width:640px;padding:1.25rem;border:1px solid #d5dbe3;border-radius:12px;background:#fff}
        .scf-form label{display:block;font-weight:600;margin-bottom:.35rem}
        .scf-form input:not([type=hidden]),.scf-form textarea{box-sizing:border-box;width:100%;padding:.7rem;border:1px solid #8994a3;border-radius:6px;font:inherit}
        .scf-form button{padding:.75rem 1.2rem;border:0;border-radius:6px;background:#174ea6;color:#fff;font-weight:700;cursor:pointer}
        .scf-notice{padding:.8rem 1rem;border-radius:6px}.scf-success{background:#e8f5e9;color:#14532d}.scf-error{background:#fff0f0;color:#8a1c1c}
        .scf-honeypot{position:absolute!important;left:-10000px!important;width:1px;height:1px;overflow:hidden}
        </style>
        <?php
        return (string) ob_get_clean();
    }

    private static function redirect_status(string $status): void {
        $url = wp_get_referer();
        if (!$url) { $url = home_url('/'); }
        $url = remove_query_arg('scf_status', $url);
        wp_safe_redirect(add_query_arg('scf_status', $status, $url));
        exit;
    }

    private static function verify_captcha(string $token, string $secret): bool {
        if ($secret === '') { return true; } // CAPTCHA is explicitly optional until configured.
        if ($token === '') { return false; }
        $response = wp_remote_post('https://www.google.com/recaptcha/api/siteverify', [
            'timeout' => 8,
            'body' => ['secret' => $secret, 'response' => $token, 'remoteip' => sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'] ?? ''))]
        ]);
        if (is_wp_error($response) || (int) wp_remote_retrieve_response_code($response) !== 200) { return false; }
        $body = json_decode(wp_remote_retrieve_body($response), true);
        return is_array($body) && !empty($body['success']);
    }

    public static function handle_submit(): void {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') { self::redirect_status('security'); }
        $nonce = isset($_POST['scf_nonce']) ? sanitize_text_field(wp_unslash($_POST['scf_nonce'])) : '';
        if (!$nonce || !wp_verify_nonce($nonce, self::NONCE_ACTION)) { self::redirect_status('security'); }

        $name = isset($_POST['scf_name']) ? sanitize_text_field(wp_unslash($_POST['scf_name'])) : '';
        $email = isset($_POST['scf_email']) ? sanitize_email(wp_unslash($_POST['scf_email'])) : '';
        $message = isset($_POST['scf_message']) ? sanitize_textarea_field(wp_unslash($_POST['scf_message'])) : '';
        $honeypot = isset($_POST['scf_company']) ? trim((string) wp_unslash($_POST['scf_company'])) : '';
        if ($honeypot !== '') { self::redirect_status('security'); }
        if ($name === '' || strlen($name) > 80 || !is_email($email) || strlen($email) > 254 || $message === '' || strlen($message) > 2000) {
            self::redirect_status('invalid');
        }

        $ip = sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
        $rate_key = self::RATE_PREFIX . hash('sha256', $ip);
        if (get_transient($rate_key)) { self::redirect_status('limit'); }
        set_transient($rate_key, 1, 60);

        $opts = self::options();
        $captcha_token = isset($_POST['g-recaptcha-response']) ? sanitize_text_field(wp_unslash($_POST['g-recaptcha-response'])) : '';
        if (!self::verify_captcha($captcha_token, (string) $opts['captcha_secret_key'])) { self::redirect_status('captcha'); }

        $to = sanitize_email($opts['notify_email']);
        if (!is_email($to)) { $to = get_option('admin_email'); }
        $subject = 'Новое сообщение с защищённой формы';
        $body = "Имя: {$name}\nEmail: {$email}\n\nСообщение:\n{$message}";
        $headers = ['Reply-To: ' . $name . ' <' . $email . '>'];
        $sent = wp_mail($to, $subject, $body, $headers);
        if (!$sent) {
            delete_transient($rate_key);
            self::redirect_status('mail');
        }
        self::redirect_status('success');
    }

    public static function admin_menu(): void {
        add_options_page('Secure CMS Forms', 'Secure CMS Forms', 'manage_options', 'scf-settings', [__CLASS__, 'settings_page']);
    }

    public static function register_settings(): void {
        register_setting('scf_settings_group', self::OPTION, [__CLASS__, 'sanitize_options']);
    }

    public static function sanitize_options($input): array {
        $input = is_array($input) ? $input : [];
        $site_key = isset($input['captcha_site_key']) ? sanitize_text_field($input['captcha_site_key']) : '';
        $secret_key = isset($input['captcha_secret_key']) ? sanitize_text_field($input['captcha_secret_key']) : '';
        // Keep the integration either fully configured or fully disabled.
        if ($site_key === '' || $secret_key === '') {
            $site_key = '';
            $secret_key = '';
        }
        return [
            'captcha_site_key' => $site_key,
            'captcha_secret_key' => $secret_key,
            'notify_email' => isset($input['notify_email']) ? sanitize_email($input['notify_email']) : get_option('admin_email')
        ];
    }

    public static function settings_page(): void {
        if (!current_user_can('manage_options')) { return; }
        $opts = self::options();
        ?>
        <div class="wrap"><h1>Secure CMS Forms</h1>
        <p>Добавьте шорткод <code>[secure_cms_form]</code> на страницу. Для CAPTCHA укажите ключи Google reCAPTCHA v2 Checkbox.</p>
        <form method="post" action="options.php">
        <?php settings_fields('scf_settings_group'); ?>
        <table class="form-table">
        <tr><th><label for="scf_notify">Email для уведомлений</label></th><td><input id="scf_notify" class="regular-text" type="email" name="<?php echo esc_attr(self::OPTION); ?>[notify_email]" value="<?php echo esc_attr($opts['notify_email']); ?>"></td></tr>
        <tr><th><label for="scf_site_key">reCAPTCHA Site Key</label></th><td><input id="scf_site_key" class="regular-text" type="text" name="<?php echo esc_attr(self::OPTION); ?>[captcha_site_key]" value="<?php echo esc_attr($opts['captcha_site_key']); ?>"></td></tr>
        <tr><th><label for="scf_secret_key">reCAPTCHA Secret Key</label></th><td><input id="scf_secret_key" class="regular-text" type="password" autocomplete="new-password" name="<?php echo esc_attr(self::OPTION); ?>[captcha_secret_key]" value="<?php echo esc_attr($opts['captcha_secret_key']); ?>"></td></tr>
        </table><?php submit_button(); ?></form>
        <p><strong>Важно:</strong> без секретного ключа CAPTCHA не считается включённой. Не вставляйте секреты в отчёты, GitHub или скриншоты.</p></div>
        <?php
    }
}
SCF_Secure_Forms::init();
register_activation_hook(__FILE__, ['SCF_Secure_Forms', 'activate']);
