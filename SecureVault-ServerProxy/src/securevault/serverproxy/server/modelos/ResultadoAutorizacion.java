package securevault.serverproxy.server.modelos;

import securevault.serverproxy.comunicacion.CodigosRespuesta;

public final class ResultadoAutorizacion {

    private final String codigo;
    private final Integer idUsuario;
    private final String rol;

    public ResultadoAutorizacion(String codigo) {
        this(codigo, null, null);
    }

    public ResultadoAutorizacion(String codigo, Integer idUsuario,
            String rol) {

        this.codigo = codigo;
        this.idUsuario = idUsuario;
        this.rol = rol;
    }

    public String getCodigo() {
        return codigo;
    }

    public Integer getIdUsuario() {
        return idUsuario;
    }

    public String getRol() {
        return rol;
    }

    public boolean estaAutorizado() {
        return CodigosRespuesta.AUTORIZADO.equals(codigo);
    }
}
