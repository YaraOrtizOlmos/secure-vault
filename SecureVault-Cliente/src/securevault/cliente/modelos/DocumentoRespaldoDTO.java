package securevault.cliente.modelos;

/**
 *
 * @author sebas
 */
public class DocumentoRespaldoDTO {
    
    private int idDocumento;
    private int idOrden;
    private String nombreArchivo;
    private String formato;
    private byte[] archivo;
    private byte[] hashDocumento;
    private int posicion;

    public DocumentoRespaldoDTO() {}

    public DocumentoRespaldoDTO(String nombreArchivo, String formato, byte[] archivo, int posicion) {
        this.nombreArchivo = nombreArchivo;
        this.formato = formato;
        this.archivo = archivo;
        this.posicion = posicion;
    }

    public int getIdDocumento() { return idDocumento; }
    public void setIdDocumento(int idDocumento) { this.idDocumento = idDocumento; }

    public int getIdOrden() { return idOrden; }
    public void setIdOrden(int idOrden) { this.idOrden = idOrden; }

    public String getNombreArchivo() { return nombreArchivo; }
    public void setNombreArchivo(String nombreArchivo) { this.nombreArchivo = nombreArchivo; }

    public String getFormato() { return formato; }
    public void setFormato(String formato) { this.formato = formato; }

    public byte[] getArchivo() { return archivo; }
    public void setArchivo(byte[] archivo) { this.archivo = archivo; }

    public byte[] getHashDocumento() { return hashDocumento; }
    public void setHashDocumento(byte[] hashDocumento) { this.hashDocumento = hashDocumento; }

    public int getPosicion() { return posicion; }
    public void setPosicion(int posicion) { this.posicion = posicion; }
}
