package securevault.serverproxy.comunicacion;

public final class MensajeAutenticado {

    private final String accessKeyId;
    private final long fechaGeneracion;
    private final String identificadorMensaje;
    private final String contenido;
    private final String hmac;

    public MensajeAutenticado(
            String accessKeyId,
            long fechaGeneracion,
            String identificadorMensaje,
            String contenido,
            String hmac) {

        this.accessKeyId = accessKeyId;
        this.fechaGeneracion = fechaGeneracion;
        this.identificadorMensaje = identificadorMensaje;
        this.contenido = contenido;
        this.hmac = hmac;
    }

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public long getFechaGeneracion() {
        return fechaGeneracion;
    }

    public String getIdentificadorMensaje() {
        return identificadorMensaje;
    }

    public String getContenido() {
        return contenido;
    }

    public String getHmac() {
        return hmac;
    }
}