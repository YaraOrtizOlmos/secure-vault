package securevault.serverproxy.server.correo;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Properties;

public final class ConfiguracionCorreo {

    public static final String VARIABLE_USUARIO = "SECUREVAULT_SMTP_USER";
    public static final String VARIABLE_CONTRASENIA = "SECUREVAULT_SMTP_PASSWORD";

    public enum Seguridad { STARTTLS, SSL }

    private static final String CARPETA_CONFIGURACION = "securevault-config";
    private static final String CARPETA_SERVIDOR = "servidor";
    private static final String ARCHIVO = "correo.properties";

    private static final int TIMEOUT_CONEXION_MS = 10_000;
    private static final int TIMEOUT_LECTURA_MS = 15_000;

    private final String host;
    private final int puerto;
    private final String usuario;
    private final char[] contrasenia;
    private final String remitente;
    private final String nombreRemitente;
    private final Seguridad seguridad;

    private ConfiguracionCorreo(String host, int puerto, String usuario,
            char[] contrasenia, String remitente, String nombreRemitente,
            Seguridad seguridad) {
        this.host = host;
        this.puerto = puerto;
        this.usuario = usuario;
        this.contrasenia = contrasenia;
        this.remitente = remitente;
        this.nombreRemitente = nombreRemitente;
        this.seguridad = seguridad;
    }

    public static Path rutaPorDefecto() {
        return Paths.get(System.getProperty("user.home"), CARPETA_CONFIGURACION,
                CARPETA_SERVIDOR, ARCHIVO);
    }

    public static ConfiguracionCorreo cargar() throws IOException {
        return cargar(rutaPorDefecto());
    }

    public static ConfiguracionCorreo cargar(Path ruta) throws IOException {
        Properties propiedades = new Properties();
        try (InputStream flujo = Files.newInputStream(ruta)) {
            propiedades.load(flujo);
        } catch (IOException e) {
            throw new IOException("No se pudo leer la configuración de correo.", e);
        }
        return desdePropiedades(propiedades, System.getenv(VARIABLE_USUARIO),
                System.getenv(VARIABLE_CONTRASENIA));
    }

    static ConfiguracionCorreo desdePropiedades(Properties p, String usuarioEntorno,
            String contraseniaEntorno) {
        String host = requerida(p, "smtp.host");
        int puerto = puerto(requerida(p, "smtp.puerto"));
        String remitente = requerida(p, "smtp.remitente");
        String nombre = p.getProperty("smtp.nombre_remitente", "SecureVault").trim();

        if (usuarioEntorno == null || usuarioEntorno.trim().isEmpty()) {
            throw new IllegalStateException("Falta la variable de entorno " + VARIABLE_USUARIO + ".");
        }
        String usuario = usuarioEntorno.trim();
        if (contraseniaEntorno == null || contraseniaEntorno.isEmpty()) {
            throw new IllegalStateException("Falta la variable de entorno " + VARIABLE_CONTRASENIA + ".");
        }
        String textoContrasenia = contraseniaEntorno;

        Seguridad seguridad;
        try {
            seguridad = Seguridad.valueOf(
                    p.getProperty("smtp.seguridad", "STARTTLS").trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("smtp.seguridad debe ser STARTTLS o SSL.", e);
        }

        return new ConfiguracionCorreo(host, puerto, usuario,
                textoContrasenia.toCharArray(), remitente, nombre, seguridad);
    }

    private static String requerida(Properties p, String clave) {
        String valor = p.getProperty(clave);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException("Falta la propiedad de correo: " + clave);
        }
        return valor.trim();
    }

    private static int puerto(String texto) {
        try {
            int valor = Integer.parseInt(texto);
            if (valor < 1 || valor > 65535) {
                throw new NumberFormatException();
            }
            return valor;
        } catch (NumberFormatException e) {
            throw new IllegalStateException("smtp.puerto no es un puerto válido.", e);
        }
    }

    public Properties propiedadesJavaMail() {
        Properties props = new Properties();
        props.put("mail.smtp.host", host);
        props.put("mail.smtp.port", String.valueOf(puerto));
        props.put("mail.smtp.auth", "true");
        props.put("mail.smtp.ssl.protocols", "TLSv1.2");
        props.put("mail.smtp.ssl.checkserveridentity", "true");
        props.put("mail.smtp.connectiontimeout", String.valueOf(TIMEOUT_CONEXION_MS));
        props.put("mail.smtp.timeout", String.valueOf(TIMEOUT_LECTURA_MS));
        props.put("mail.smtp.writetimeout", String.valueOf(TIMEOUT_LECTURA_MS));
        if (seguridad == Seguridad.SSL) {
            props.put("mail.smtp.ssl.enable", "true");
        } else {
            props.put("mail.smtp.starttls.enable", "true");
            props.put("mail.smtp.starttls.required", "true");
        }
        return props;
    }

    public String getHost() {
        return host;
    }

    public int getPuerto() {
        return puerto;
    }

    public String getUsuario() {
        return usuario;
    }

    public char[] copiaContrasenia() {
        return contrasenia.clone();
    }

    public String getRemitente() {
        return remitente;
    }

    public String getNombreRemitente() {
        return nombreRemitente;
    }

    public Seguridad getSeguridad() {
        return seguridad;
    }

    public void limpiar() {
        Arrays.fill(contrasenia, '\0');
    }

    @Override
    public String toString() {
        return "ConfiguracionCorreo{host=" + host + ", puerto=" + puerto
                + ", seguridad=" + seguridad + "}";
    }
}
