package securevault.serverproxy.comunicacion;

import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

public final class ComunicacionTramas {

    private static final int TAMANO_CABECERA = 4;

    private ComunicacionTramas() {
    }

    public static void enviarTrama(
            DataOutputStream salida,
            String datos,
            int limiteBytes) throws IOException {

        if (limiteBytes <= 0) {
            throw new IllegalArgumentException(
                    "El límite de la trama debe ser positivo.");
        }

        if (datos == null || datos.isEmpty()) {
            throw new IllegalArgumentException(
                    "El contenido de la trama es obligatorio.");
        }

        byte[] contenido = datos.getBytes(
                StandardCharsets.UTF_8);

        if (!esLongitudValida(contenido.length, limiteBytes)) {
            throw new IllegalArgumentException(
                    "La longitud de la trama a enviar no está permitida.");
        }

        salida.writeInt(contenido.length);
        salida.write(contenido);
        salida.flush();
    }

    public static String recibirTrama(
            Socket socket,
            int limiteBytes,
            int tiempoLectura,
            int plazoMaximoTrama) throws IOException {

        if (limiteBytes <= 0
                || tiempoLectura <= 0
                || plazoMaximoTrama <= 0) {

            throw new IllegalArgumentException(
                    "Los límites de recepción deben ser positivos.");
        }

        InputStream entrada = socket.getInputStream();

        int timeoutOriginal = socket.getSoTimeout();

        long plazo = System.nanoTime()
                + TimeUnit.MILLISECONDS.toNanos(
                        plazoMaximoTrama);

        byte[] cabecera = new byte[TAMANO_CABECERA];

        leerBytes(
                socket, entrada, cabecera,
                tiempoLectura, plazo);

        int longitud = ByteBuffer.wrap(cabecera).getInt();

        if (!esLongitudValida(longitud, limiteBytes)) {
            throw new IOException(
                    "La longitud de la trama recibida no está permitida.");
        }

        byte[] contenido = new byte[longitud];

        leerBytes(
                socket, entrada, contenido,
                tiempoLectura, plazo);

        String datos = decodificarContenido(contenido);

        socket.setSoTimeout(timeoutOriginal);

        return datos;
    }

    private static boolean esLongitudValida(
            int longitud, int limiteBytes) {

        return longitud > 0 && longitud <= limiteBytes;
    }

    private static void leerBytes(
            Socket socket,
            InputStream entrada,
            byte[] destino,
            int tiempoLectura,
            long plazo) throws IOException {

        int bytesLeidos = 0;

        while (bytesLeidos < destino.length) {

            long tiempoRestante = plazo - System.nanoTime();

            if (tiempoRestante <= 0) {
                throw new SocketTimeoutException(
                        "Se agotó el plazo máximo de la trama.");
            }

            long milisegundosRestantes = Math.max(
                    1,
                    TimeUnit.NANOSECONDS.toMillis(
                            tiempoRestante));

            int timeout = (int) Math.min(
                    tiempoLectura,
                    milisegundosRestantes);

            socket.setSoTimeout(timeout);

            int cantidad = entrada.read(
                    destino,
                    bytesLeidos,
                    destino.length - bytesLeidos);

            if (cantidad == -1) {
                throw new EOFException(
                        "La conexión terminó antes de recibir "
                        + "la trama completa.");
            }

            bytesLeidos += cantidad;

            if (plazo - System.nanoTime() <= 0) {
                throw new SocketTimeoutException(
                        "Se agotó el plazo máximo de la trama.");
            }
        }
    }

    private static String decodificarContenido(
            byte[] contenido) throws IOException {

        try {
            return StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(contenido))
                    .toString();

        } catch (CharacterCodingException ex) {
            throw new IOException(
                    "La trama contiene una codificación UTF-8 inválida.",
                    ex);
        }
    }
}