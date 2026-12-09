package securevault.cliente.modelos;

/**
 *
 * @author sebas
 */
public class PreparacionEvaluacionDTO {
    
    private int idOrden;
    private String decision;
    private long fechaEvaluacionEpochMillis;

    public PreparacionEvaluacionDTO() {}

    public PreparacionEvaluacionDTO(int idOrden, String decision, long fechaEvaluacionEpochMillis) {
        this.idOrden = idOrden;
        this.decision = decision;
        this.fechaEvaluacionEpochMillis = fechaEvaluacionEpochMillis;
    }

    public int getIdOrden() { return idOrden; }
    public void setIdOrden(int idOrden) { this.idOrden = idOrden; }

    public String getDecision() { return decision; }
    public void setDecision(String decision) { this.decision = decision; }

    public long getFechaEvaluacionEpochMillis() { return fechaEvaluacionEpochMillis; }
    public void setFechaEvaluacionEpochMillis(long fechaEvaluacionEpochMillis) {
        this.fechaEvaluacionEpochMillis = fechaEvaluacionEpochMillis;
    }
    
}
