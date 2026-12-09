package securevault.serverproxy.proxy;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public final class LimitadorSolicitudes {

    private static final long DURACION_VENTANA = TimeUnit.SECONDS.toNanos(1);
    private static final long TIEMPO_INACTIVIDAD = TimeUnit.SECONDS.toNanos(60);
    private static final int MAXIMO_REGISTROS = 1000;

    private final int limiteSolicitudes;
    private final Map<String, RegistroSolicitudes> registros;

    public LimitadorSolicitudes(int limiteSolicitudes) {
        if (limiteSolicitudes <= 0) {
            throw new IllegalArgumentException(
                    "El límite de solicitudes debe ser positivo.");
        }
        
        this.limiteSolicitudes = limiteSolicitudes;
        this.registros = new HashMap<>();
    }

    public boolean permitirSolicitud(String direccionIp) {
        if (direccionIp == null || direccionIp.isEmpty()) {
            throw new IllegalArgumentException(
                    "La dirección IP es obligatoria.");
        }

        long tiempoActual = System.nanoTime();
        eliminarRegistrosInactivos(tiempoActual);

        RegistroSolicitudes registro = registros.get(direccionIp);

        if (registro == null) {
            if (registros.size() >= MAXIMO_REGISTROS) {
                return false;
            }
            
            registros.put(
                    direccionIp,
                    new RegistroSolicitudes(tiempoActual));

            return true;
        }

        registro.ultimaSolicitud = tiempoActual;

        if (haTerminadoVentana(registro, tiempoActual)) {
            registro.inicioVentana = tiempoActual;
            registro.cantidadSolicitudes = 1;
            return true;
        }

        if (registro.cantidadSolicitudes >= limiteSolicitudes) {
            return false;
        }

        registro.cantidadSolicitudes++;

        return true;
    }

    private boolean haTerminadoVentana(
            RegistroSolicitudes registro, long tiempoActual) {

        return tiempoActual - registro.inicioVentana >= DURACION_VENTANA;
    }

    private void eliminarRegistrosInactivos(long tiempoActual) {
        registros.entrySet().removeIf(entrada ->
                tiempoActual - entrada.getValue().ultimaSolicitud
                >= TIEMPO_INACTIVIDAD);
    }

    private static final class RegistroSolicitudes {
        private long inicioVentana;
        private long ultimaSolicitud;
        private int cantidadSolicitudes;

        private RegistroSolicitudes(long tiempoActual) {
            this.inicioVentana = tiempoActual;
            this.ultimaSolicitud = tiempoActual;
            this.cantidadSolicitudes = 1;
        }
    }
}
