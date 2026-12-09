package securevault.serverproxy.configuracion;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

public final class ConfiguracionServidor {

    private static final Path RUTA_BASE = Paths.get(
            System.getProperty("user.home"),
            "securevault-config",
            "servidor"
    ).toAbsolutePath().normalize();

    private static final String HOST_SERVIDOR;
    private static final int PUERTO_SERVIDOR;

    private static final String ACCESS_KEY_ID;

    private static final Path RUTA_ALMACEN_IDENTIDAD;

    private static final int LIMITE_TRAMA;
    private static final int TIEMPO_LECTURA;
    private static final int PLAZO_MAXIMO_TRAMA;

    static {
        Properties propiedades = cargarConfiguracion();

        HOST_SERVIDOR = leerPropiedad(
                propiedades, "servidor.host");

        if (!HOST_SERVIDOR.equals("127.0.0.1")) {
            throw new IllegalStateException(
                    "El servidor debe utilizar la interfaz local.");
        }

        PUERTO_SERVIDOR = leerEntero(
                propiedades, "servidor.port", 1, 65535);

        ACCESS_KEY_ID = leerPropiedad(
                propiedades, "psk.access_key_id");

        RUTA_ALMACEN_IDENTIDAD = resolverRutaArchivo(
                propiedades, "tls.identidad");

        LIMITE_TRAMA = leerEntero(
                propiedades, "limites.trama_bytes",
                1, 41943040);

        TIEMPO_LECTURA = leerEntero(
                propiedades, "lectura.timeout_milisegundos",
                1, 30000);

        PLAZO_MAXIMO_TRAMA = leerEntero(
                propiedades, "trama.plazo_maximo_milisegundos",
                1, 60000);
    }

    private ConfiguracionServidor() {
    }

    private static Properties cargarConfiguracion() {

        Path rutaConfiguracion =
                RUTA_BASE.resolve("servidor.properties");

        Properties propiedades = new Properties();

        try (Reader lector = Files.newBufferedReader(
                rutaConfiguracion, StandardCharsets.UTF_8)) {

            propiedades.load(lector);

            return propiedades;

        } catch (IOException | IllegalArgumentException ex) {
            throw new IllegalStateException(
                    "No fue posible cargar la configuración del servidor.",
                    ex);
        }
    }

    private static String leerPropiedad(
            Properties propiedades, String nombre) {

        String valor = propiedades.getProperty(nombre);

        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException(
                    "Propiedad requerida: " + nombre);
        }

        return valor.trim();
    }

    private static int leerEntero(
            Properties propiedades, String nombre,
            int minimo, int maximo) {

        String valor = leerPropiedad(propiedades, nombre);
        int numero;

        try {
            numero = Integer.parseInt(valor);

        } catch (NumberFormatException ex) {
            throw new IllegalStateException(
                    "La propiedad debe ser un número entero: "
                    + nombre, ex);
        }

        if (numero < minimo || numero > maximo) {
            throw new IllegalStateException(
                    "Valor fuera del rango permitido: " + nombre);
        }

        return numero;
    }

    private static Path resolverRuta(
            Properties propiedades, String nombre) {

        Path rutaRelativa = Paths.get(
                leerPropiedad(propiedades, nombre));

        if (rutaRelativa.isAbsolute()) {
            throw new IllegalStateException(
                    "Se requiere una ruta relativa: " + nombre);
        }

        Path ruta = RUTA_BASE.resolve(rutaRelativa).normalize();

        if (!ruta.startsWith(RUTA_BASE)
                || ruta.equals(RUTA_BASE)) {
            throw new IllegalStateException(
                    "Ruta no permitida: " + nombre);
        }

        return ruta;
    }

    private static Path resolverRutaArchivo(
            Properties propiedades, String nombre) {

        Path ruta = resolverRuta(propiedades, nombre);

        if (!Files.isRegularFile(ruta)
                || !Files.isReadable(ruta)) {
            throw new IllegalStateException(
                    "Archivo inexistente o inaccesible: " + nombre);
        }

        return ruta;
    }

    public static String getHostServidor() {
        return HOST_SERVIDOR;
    }

    public static int getPuertoServidor() {
        return PUERTO_SERVIDOR;
    }

    public static String getAccessKeyId() {
        return ACCESS_KEY_ID;
    }

    public static Path getRutaAlmacenIdentidad() {
        return RUTA_ALMACEN_IDENTIDAD;
    }

    public static int getLimiteTrama() {
        return LIMITE_TRAMA;
    }

    public static int getTiempoLectura() {
        return TIEMPO_LECTURA;
    }

    public static int getPlazoMaximoTrama() {
        return PLAZO_MAXIMO_TRAMA;
    }
}