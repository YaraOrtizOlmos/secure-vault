package securevault.cliente.modelos;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;

/**
 *
 * @author sebas
 */
public class OrdenFinancieraDTO {
    
    private int idOrden;
    private String folio;
    private String fechaRegistro;
    private String fechaEvaluacion;
    private BigDecimal monto;
    private String beneficiario;
    private String descripcion;
    private String estado;
    private String nombreSolicitante;
    private String nombreAutorizador;
    private byte[] firmaSolicitante;
    private byte[] firmaAutorizador;
    private List<DocumentoRespaldoDTO> documentos;
    private int idSolicitante;
    // Se guardan en milisegundos UTC independientes del texto de tabla para coincidir exactamente al firmar
    private long fechaRegistroEpochMillis;
    private long fechaEvaluacionEpochMillis;
    private int idAutorizador;

    public OrdenFinancieraDTO() {
        this.documentos = new ArrayList<>();
    }

    public int getIdOrden() { return idOrden; }
    public void setIdOrden(int idOrden) { this.idOrden = idOrden; }

    public String getFolio() { return folio; }
    public void setFolio(String folio) { this.folio = folio; }

    public String getFechaRegistro() { return fechaRegistro; }
    public void setFechaRegistro(String fechaRegistro) { this.fechaRegistro = fechaRegistro; }

    public String getFechaEvaluacion() { return fechaEvaluacion; }
    public void setFechaEvaluacion(String fechaEvaluacion) { this.fechaEvaluacion = fechaEvaluacion; }

    public BigDecimal getMonto() { return monto; }
    public void setMonto(BigDecimal monto) { this.monto = monto; }

    public String getBeneficiario() { return beneficiario; }
    public void setBeneficiario(String beneficiario) { this.beneficiario = beneficiario; }

    public String getDescripcion() { return descripcion; }
    public void setDescripcion(String descripcion) { this.descripcion = descripcion; }

    public String getEstado() { return estado; }
    public void setEstado(String estado) { this.estado = estado; }

    public String getNombreSolicitante() { return nombreSolicitante; }
    public void setNombreSolicitante(String nombreSolicitante) { this.nombreSolicitante = nombreSolicitante; }

    public String getNombreAutorizador() { return nombreAutorizador; }
    public void setNombreAutorizador(String nombreAutorizador) { this.nombreAutorizador = nombreAutorizador; }

    public byte[] getFirmaSolicitante() { return firmaSolicitante; }
    public void setFirmaSolicitante(byte[] firmaSolicitante) { this.firmaSolicitante = firmaSolicitante; }

    public byte[] getFirmaAutorizador() { return firmaAutorizador; }
    public void setFirmaAutorizador(byte[] firmaAutorizador) { this.firmaAutorizador = firmaAutorizador; }

    public List<DocumentoRespaldoDTO> getDocumentos() { return documentos; }
    public void setDocumentos(List<DocumentoRespaldoDTO> documentos) { this.documentos = documentos; }

    public int getIdSolicitante() { return idSolicitante; }
    public void setIdSolicitante(int idSolicitante) { this.idSolicitante = idSolicitante; }

    public long getFechaRegistroEpochMillis() { return fechaRegistroEpochMillis; }
    public void setFechaRegistroEpochMillis(long fechaRegistroEpochMillis) { this.fechaRegistroEpochMillis = fechaRegistroEpochMillis; }

    public long getFechaEvaluacionEpochMillis() { return fechaEvaluacionEpochMillis; }
    public void setFechaEvaluacionEpochMillis(long fechaEvaluacionEpochMillis) { this.fechaEvaluacionEpochMillis = fechaEvaluacionEpochMillis; }
    
    public int getIdAutorizador() { return idAutorizador; }

    public void setIdAutorizador(int idAutorizador) { this.idAutorizador = idAutorizador; }
    
    // Getter derivado para mostrar el conteo en la columna "Documentos" de Mis solicitudes
    public String getResumenDocumentos() {
        if (documentos == null) {
            return "Ver detalle";
        }
        int cantidad = documentos.size();
        return cantidad + (cantidad == 1 ? " documento" : " documentos");
    }
}
