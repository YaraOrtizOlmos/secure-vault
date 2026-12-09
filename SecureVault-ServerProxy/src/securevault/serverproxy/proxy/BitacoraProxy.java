package securevault.serverproxy.proxy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.logging.FileHandler;
import java.util.logging.Formatter;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

public final class BitacoraProxy {

    private final Logger logger;
    private final FileHandler manejadorArchivo;

    public BitacoraProxy(
            Path ruta,
            int maximoBytes,
            int cantidadArchivos)
            throws IOException {

        if (ruta == null
                || maximoBytes <= 0
                || cantidadArchivos <= 0) {

            throw new IllegalArgumentException(
                    "La configuración de la bitácora es inválida.");
        }

        Path rutaAbsoluta = ruta.toAbsolutePath().normalize();

        Files.createDirectories(rutaAbsoluta.getParent());

        logger = Logger.getAnonymousLogger();
        logger.setUseParentHandlers(false);
        logger.setLevel(Level.ALL);

        manejadorArchivo = new FileHandler(
                rutaAbsoluta.toString(),
                maximoBytes,
                cantidadArchivos,
                true);

        try {
            manejadorArchivo.setEncoding("UTF-8");
            manejadorArchivo.setLevel(Level.ALL);
            manejadorArchivo.setFormatter(new FormatoBitacora());

            logger.addHandler(manejadorArchivo);
        } catch (IOException | RuntimeException ex) {
            manejadorArchivo.close();
            throw ex;
        }
    }

    public void registrarEventoSeguridad(
            TipoEvento evento, String direccionIp) {

        if (evento == null) {
            throw new IllegalArgumentException(
                    "El tipo de evento es obligatorio.");
        }

        String ip = validarDireccionIp(direccionIp);

        String mensaje = ip
                + " | " + evento.name()
                + " | " + evento.descripcion;

        logger.log(evento.nivel, mensaje);
    }

    private String validarDireccionIp(String direccionIp) {
        if (direccionIp == null
                || direccionIp.length() > 64
                || !direccionIp.matches("[0-9a-fA-F:.]+")) {

            return "IP_NO_DISPONIBLE";
        }

        return direccionIp;
    }

    public void cerrar() {
        logger.removeHandler(manejadorArchivo);
        manejadorArchivo.close();
    }

    private static final class FormatoBitacora extends Formatter {
        @Override
        public String format(LogRecord registro) {

            return Instant.ofEpochMilli(registro.getMillis())
                    + " | " + registro.getLevel().getName()
                    + " | " + registro.getMessage()
                    + System.lineSeparator();
        }
    }

    public enum TipoEvento {
        LIMITE_SOLICITUDES(
                Level.WARNING,
                "Solicitud rechazada por el límite de solicitudes."),

        TRAMA_INVALIDA(
                Level.WARNING,
                "Se recibió una trama inválida."),

        CIFRADO_INVALIDO(
                Level.WARNING,
                "No fue posible validar el mensaje cifrado."),

        SOLICITUD_INVALIDA(
                Level.WARNING,
                "La solicitud no cumple el contrato de comunicación."),

        TIEMPO_ESPERA_AGOTADO(
                Level.WARNING,
                "Se agotó el tiempo de espera de la comunicación."),

        SERVIDOR_NO_DISPONIBLE(
                Level.SEVERE,
                "No fue posible establecer comunicación con el servidor."),

        RESPUESTA_NO_AUTENTICADA(
                Level.WARNING,
                "La respuesta del servidor no pudo autenticarse."),

        RESPUESTA_REPETIDA(
                Level.WARNING,
                "La respuesta fue rechazada por el control de repeticiones."),

        ERROR_COMUNICACION(
                Level.WARNING,
                "Ocurrió un error durante la comunicación."),

        ERROR_INTERNO(
                Level.SEVERE,
                "Ocurrió un error interno durante el procesamiento.");

        private final Level nivel;
        private final String descripcion;

        TipoEvento(Level nivel, String descripcion) {
            this.nivel = nivel;
            this.descripcion = descripcion;
        }
    }
}