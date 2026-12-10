package securevault.serverproxy.server.modelos;

import java.math.BigDecimal;

public final class OrdenDescifrada {

    private final Orden orden;
    private final BigDecimal monto;
    private final String beneficiario;
    private final String descripcion;

    public OrdenDescifrada(Orden orden, BigDecimal monto,
            String beneficiario, String descripcion) {

        this.orden = orden;
        this.monto = monto;
        this.beneficiario = beneficiario;
        this.descripcion = descripcion;
    }

    public Orden getOrden() {
        return orden;
    }

    public BigDecimal getMonto() {
        return monto;
    }

    public String getBeneficiario() {
        return beneficiario;
    }

    public String getDescripcion() {
        return descripcion;
    }
}