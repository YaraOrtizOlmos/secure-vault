package securevault.cliente.excepciones;

/**
 *
 * @author sebas
 */
public class ErrorServicioException extends Exception{
    
    private final String codigo;

    public ErrorServicioException(String codigo, String mensaje) {
        super(mensaje);
        this.codigo = codigo;
    }

    public ErrorServicioException(
            String codigo, String mensaje, Throwable causa) {
        super(mensaje, causa);
        this.codigo = codigo;
    }

    public String getCodigo() {
        return codigo;
    }
    
}
