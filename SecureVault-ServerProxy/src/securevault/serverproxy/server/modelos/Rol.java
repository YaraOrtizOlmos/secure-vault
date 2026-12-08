package securevault.serverproxy.server.modelos;

public final class Rol {

    private final int idRol;
    private final String descripcion;

    public Rol(int idRol, String descripcion) {
        this.idRol = idRol;
        this.descripcion = descripcion;
    }

    public int getIdRol() {
        return idRol;
    }

    public String getDescripcion() {
        return descripcion;
    }
}