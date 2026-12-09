package securevault.serverproxy.seguridad;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

public final class ControlMensajesRepetidos {

    private static final long VIGENCIA_MILISEGUNDOS = 60000;
    private static final long TOLERANCIA_FUTURO = 5000;
    private static final int MAXIMO_IDENTIFICADORES = 10000;

    private final ConcurrentMap<String, Long> identificadoresUtilizados;

    public ControlMensajesRepetidos() {
        this.identificadoresUtilizados = new ConcurrentHashMap<>();
    }

    public synchronized boolean validarYRegistrarMensaje(
            String identificadorMensaje,
            long fechaGeneracion) {

        if (identificadorMensaje == null || identificadorMensaje.isEmpty()) {
            return false;
        }

        long tiempoActual = System.currentTimeMillis();

        if (!esMensajeVigente(fechaGeneracion, tiempoActual)) {
            return false;
        }

        eliminarIdentificadoresVencidos(tiempoActual);

        if (identificadoresUtilizados.size() >= MAXIMO_IDENTIFICADORES) {
            return false;
        }

        long fechaExpiracion = fechaGeneracion + VIGENCIA_MILISEGUNDOS;

        Long registroAnterior =
                identificadoresUtilizados.putIfAbsent(
                        identificadorMensaje,
                        fechaExpiracion);

        return registroAnterior == null;
    }

    private boolean esMensajeVigente(
            long fechaGeneracion,
            long tiempoActual) {

        return fechaGeneracion > 0
                && fechaGeneracion >= tiempoActual - VIGENCIA_MILISEGUNDOS
                && fechaGeneracion <= tiempoActual + TOLERANCIA_FUTURO;
    }

    private void eliminarIdentificadoresVencidos(
            long tiempoActual) {

        for (Map.Entry<String, Long> registro
                : identificadoresUtilizados.entrySet()) {

            if (registro.getValue() < tiempoActual) {
                identificadoresUtilizados.remove(
                        registro.getKey(),
                        registro.getValue());
            }
        }
    }
}