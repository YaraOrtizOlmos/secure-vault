package securevault.cliente.modelos;

/**
 *
 * @author sebas
 */
public class PreparacionOrdenDTO {
    
    private String folio;
    private long fechaRegistroEpochMillis;

    public PreparacionOrdenDTO() {}

    public PreparacionOrdenDTO(String folio, long fechaRegistroEpochMillis) {
        this.folio = folio;
        this.fechaRegistroEpochMillis = fechaRegistroEpochMillis;
    }

    public String getFolio() { return folio; }
    public void setFolio(String folio) { this.folio = folio; }

    public long getFechaRegistroEpochMillis() { return fechaRegistroEpochMillis; }
    public void setFechaRegistroEpochMillis(long fechaRegistroEpochMillis) {
        this.fechaRegistroEpochMillis = fechaRegistroEpochMillis;
    }
    
}
