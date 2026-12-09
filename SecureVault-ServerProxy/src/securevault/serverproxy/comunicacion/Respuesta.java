package securevault.serverproxy.comunicacion;

import com.google.gson.JsonObject;

public final class Respuesta {

    private final String idSolicitud;
    private final boolean exito;
    private final String codigo;
    private final String mensaje;
    private final JsonObject datos;

    public Respuesta(
            String idSolicitud,
            boolean exito,
            String codigo,
            String mensaje,
            JsonObject datos) {

        this.idSolicitud = idSolicitud;
        this.exito = exito;
        this.codigo = codigo;
        this.mensaje = mensaje;
        this.datos = datos == null ? null : datos.deepCopy();
    }

    public String getIdSolicitud() {
        return idSolicitud;
    }

    public boolean isExito() {
        return exito;
    }

    public String getCodigo() {
        return codigo;
    }

    public String getMensaje() {
        return mensaje;
    }

    public JsonObject getDatos() {
        return datos == null ? null : datos.deepCopy();
    }
}