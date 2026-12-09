package securevault.cliente.excepciones;

/**
 *
 * @author sebas
 */
public class ErrorConexionException extends Exception {

    /**
     * Creates a new instance of <code>ErrorConexionException</code> without
     * detail message.
     */
    public ErrorConexionException() {
    }

    /**
     * Constructs an instance of <code>ErrorConexionException</code> with the
     * specified detail message.
     *
     * @param msg the detail message.
     */
    public ErrorConexionException(String msg) {
        super(msg);
    }
    
    public ErrorConexionException(String msg, Throwable causa) {
        super(msg, causa);
    }
}
