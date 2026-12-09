package securevault.serverproxy.comunicacion;

public final class MensajeCifrado {

    private final String llaveCifrada;
    private final String iv;
    private final String datosCifrados;

    public MensajeCifrado(
            String llaveCifrada,
            String iv,
            String datosCifrados) {

        this.llaveCifrada = llaveCifrada;
        this.iv = iv;
        this.datosCifrados = datosCifrados;
    }

    public String getLlaveCifrada() {
        return llaveCifrada;
    }

    public String getIv() {
        return iv;
    }

    public String getDatosCifrados() {
        return datosCifrados;
    }
}