package securevault.serverproxy.configuracion;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

public final class ConfiguracionProxy {

    private static final Path RUTA_BASE = Paths.get(
            System.getProperty("user.home"),
            "securevault-config",
            "proxy"
    ).toAbsolutePath().normalize();

    private static final String HOST_PROXY;
    private static final int PUERTO_PROXY;

    private static final String HOST_SERVIDOR;
    private static final int PUERTO_SERVIDOR;

    private static final String ACCESS_KEY_ID;

    private static final Path RUTA_CLAVE_PRIVADA;
    private static final Path RUTA_ALMACEN_CONFIANZA;

    private static final int LIMITE_TRAMA_CLIENTE;
    private static final int LIMITE_TRAMA_SERVIDOR;
    private static final int LIMITE_SOLICITUDES_POR_SEGUNDO;

    private static final int TIEMPO_CONEXION;
    private static final int TIEMPO_LECTURA;
    private static final int PLAZO_MAXIMO_TRAMA;

    private static final Path RUTA_BITACORA;
    private static final int TAMANO_MAXIMO_BITACORA;
    private static final int CANTIDAD_ARCHIVOS_BITACORA;

    static {
        Properties propiedades = cargarConfiguracion();

        HOST_PROXY = leerPropiedad(
                propiedades, "proxy.host");

        if (!HOST_PROXY.equals("0.0.0.0")
                && !HOST_PROXY.equals("127.0.0.1")) {
            throw new IllegalStateException(
                    "La dirección del proxy no es válida.");
        }

        PUERTO_PROXY = leerEntero(
                propiedades, "proxy.port", 1, 65535);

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

        RUTA_CLAVE_PRIVADA = resolverRutaArchivo(
                propiedades, "proxy.clave_privada");

        RUTA_ALMACEN_CONFIANZA = resolverRutaArchivo(
                propiedades, "tls.certificados_confiables");

        LIMITE_TRAMA_CLIENTE = leerEntero(
                propiedades, "limites.trama_cliente_bytes",
                1, 52428800);

        LIMITE_TRAMA_SERVIDOR = leerEntero(
                propiedades, "limites.trama_servidor_bytes",
                1, 41943040);

        LIMITE_SOLICITUDES_POR_SEGUNDO = leerEntero(
                propiedades, "limites.solicitudes_por_segundo",
                1, 5);

        TIEMPO_CONEXION = leerEntero(
                propiedades, "conexion.timeout_milisegundos",
                1, 5000);

        TIEMPO_LECTURA = leerEntero(
                propiedades, "lectura.timeout_milisegundos",
                1, 30000);

        PLAZO_MAXIMO_TRAMA = leerEntero(
                propiedades, "trama.plazo_maximo_milisegundos",
                1, 60000);

        RUTA_BITACORA = resolverRuta(
                propiedades, "logs.archivo");

        TAMANO_MAXIMO_BITACORA = leerEntero(
                propiedades, "logs.maximo_bytes",
                1, 5242880);

        CANTIDAD_ARCHIVOS_BITACORA = leerEntero(
                propiedades, "logs.cantidad_archivos",
                1, 3);
    }

    private ConfiguracionProxy() {
    }

    private static Properties cargarConfiguracion() {

        Path rutaConfiguracion =
                RUTA_BASE.resolve("proxy.properties");

        Properties propiedades = new Properties();

        try (Reader lector = Files.newBufferedReader(
                rutaConfiguracion, StandardCharsets.UTF_8)) {

            propiedades.load(lector);

            return propiedades;

        } catch (IOException | IllegalArgumentException ex) {
            throw new IllegalStateException(
                    "No fue posible cargar la configuración del proxy.",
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

    public static String getHostProxy() {
        return HOST_PROXY;
    }

    public static int getPuertoProxy() {
        return PUERTO_PROXY;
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

    public static Path getRutaClavePrivada() {
        return RUTA_CLAVE_PRIVADA;
    }

    public static Path getRutaAlmacenConfianza() {
        return RUTA_ALMACEN_CONFIANZA;
    }

    public static int getLimiteTramaCliente() {
        return LIMITE_TRAMA_CLIENTE;
    }

    public static int getLimiteTramaServidor() {
        return LIMITE_TRAMA_SERVIDOR;
    }

    public static int getLimiteSolicitudesPorSegundo() {
        return LIMITE_SOLICITUDES_POR_SEGUNDO;
    }

    public static int getTiempoConexion() {
        return TIEMPO_CONEXION;
    }

    public static int getTiempoLectura() {
        return TIEMPO_LECTURA;
    }

    public static int getPlazoMaximoTrama() {
        return PLAZO_MAXIMO_TRAMA;
    }

    public static Path getRutaBitacora() {
        return RUTA_BITACORA;
    }

    public static int getTamanoMaximoBitacora() {
        return TAMANO_MAXIMO_BITACORA;
    }

    public static int getCantidadArchivosBitacora() {
        return CANTIDAD_ARCHIVOS_BITACORA;
    }
}