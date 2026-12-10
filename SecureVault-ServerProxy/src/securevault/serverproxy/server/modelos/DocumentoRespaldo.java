package securevault.serverproxy.server.modelos;

public final class DocumentoRespaldo {

    private final int idDocumento;
    private final int idOrden;
    private final String nombreArchivo;
    private final byte[] archivo;
    private final byte[] hashDocumento;
    private final int posicion;

    public DocumentoRespaldo(int idDocumento,
            int idOrden,
            String nombreArchivo,
            byte[] archivo,
            byte[] hashDocumento,
            int posicion) {

        this.idDocumento = idDocumento;
        this.idOrden = idOrden;
        this.nombreArchivo = nombreArchivo;
        this.archivo = archivo == null ? null : archivo.clone();
        this.hashDocumento = hashDocumento == null ? null : hashDocumento.clone();
        this.posicion = posicion;
    }

    public DocumentoRespaldo(
            String nombreArchivo,
            byte[] archivo,
            byte[] hashDocumento,
            int posicion) {

        this(0, 0, nombreArchivo, archivo,hashDocumento, posicion);
    }

    public int getIdDocumento() {
        return idDocumento;
    }

    public int getIdOrden() {
        return idOrden;
    }

    public String getNombreArchivo() {
        return nombreArchivo;
    }

    public byte[] getArchivo() {
        return archivo == null ? null : archivo.clone();
    }

    public byte[] getHashDocumento() {
        return hashDocumento == null
                ? null : hashDocumento.clone();
    }

    public int getPosicion() {
        return posicion;
    }

    public static final class DatosDocumento {

        private final int idDocumento;
        private final String nombreArchivo;
        private final int posicion;

        public DatosDocumento(int idDocumento,
                String nombreArchivo,
                int posicion) {

            this.idDocumento = idDocumento;
            this.nombreArchivo = nombreArchivo;
            this.posicion = posicion;
        }

        public int getIdDocumento() {
            return idDocumento;
        }

        public String getNombreArchivo() {
            return nombreArchivo;
        }

        public int getPosicion() {
            return posicion;
        }
    }
}