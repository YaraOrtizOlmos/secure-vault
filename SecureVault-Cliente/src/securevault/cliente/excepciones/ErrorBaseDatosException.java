package securevault.cliente.excepciones;

/**
 *
 * @author sebas
 */
public class ErrorBaseDatosException extends Exception {

    /**
     * Creates a new instance of <code>ErrorBaseDatosException</code> without
     * detail message.
     */
    public ErrorBaseDatosException() {
    }

    /**
     * Constructs an instance of <code>ErrorBaseDatosException</code> with the
     * specified detail message.
     *
     * @param msg the detail message.
     */
    public ErrorBaseDatosException(String msg) {
        super(msg);
    }
}
