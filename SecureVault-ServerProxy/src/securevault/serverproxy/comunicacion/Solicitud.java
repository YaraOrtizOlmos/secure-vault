package securevault.serverproxy.comunicacion;

import com.google.gson.JsonObject;

public final class Solicitud {

    private final String idSolicitud;
    private final Operacion operacion;
    private final String token;
    private final JsonObject datos;

    public Solicitud(
            String idSolicitud,
            Operacion operacion,
            String token,
            JsonObject datos) {

        this.idSolicitud = idSolicitud;
        this.operacion = operacion;
        this.token = token;
        this.datos = datos == null ? null : datos.deepCopy();
    }

    public String getIdSolicitud() {
        return idSolicitud;
    }

    public Operacion getOperacion() {
        return operacion;
    }

    public String getToken() {
        return token;
    }

    public JsonObject getDatos() {
        return datos == null ? null : datos.deepCopy();
    }
}