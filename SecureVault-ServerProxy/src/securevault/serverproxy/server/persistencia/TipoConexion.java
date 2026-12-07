package securevault.serverproxy.server.persistencia;

public enum TipoConexion {
    AUTENTICACION("db.auth", "sv_auth"),
    SOLICITANTE("db.solicitante", "sv_solicitante"),
    AUTORIZADOR("db.autorizador", "sv_autorizador"),
    AUDITOR("db.auditor", "sv_auditor");

    private final String prefijoPropiedades;
    private final String usuario;

    TipoConexion(String prefijoPropiedades, String usuario) {
        this.prefijoPropiedades = prefijoPropiedades;
        this.usuario = usuario;
    }

    public String getPrefijoPropiedades() {
        return prefijoPropiedades;
    }

    public String getUsuario() {
        return usuario;
    }
}
