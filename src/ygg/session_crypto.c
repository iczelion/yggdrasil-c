/* Port of ironwood/encrypted groupAuth from commit 0712eccbb962. */
#include "yggdrasil/session_crypto.h"
#include "yggdrasil/sha256.h"
#include <stdlib.h>
#include <string.h>
int ygg_session_group_auth_init(ygg_session_group_auth *auth,const uint8_t *password,size_t password_length)
{
    static const uint8_t prefix[]="ironwood/encrypted";
    uint8_t *input;
    if(auth==NULL||(password_length!=0&&password==NULL))return -1;
    memset(auth,0,sizeof *auth);
    if(password_length==0)return 0;
    if(password_length>SIZE_MAX-sizeof prefix)return -1;
    input=(uint8_t *)malloc(sizeof prefix+password_length);if(input==NULL)return -1;
    memcpy(input,prefix,sizeof prefix);memcpy(input+sizeof prefix,password,password_length);
    if(ygg_sha256(auth->secret,input,sizeof prefix+password_length)!=0){memset(input,0,sizeof prefix+password_length);free(input);return -1;}
    memset(input,0,sizeof prefix+password_length);free(input);auth->enabled=1;return 0;
}
const uint8_t *ygg_session_group_auth_preimage(const ygg_session_group_auth *auth,size_t *length_out)
{
    if(length_out)*length_out=(auth&&auth->enabled)?YGG_SESSION_AUTH_SIZE:0;
    return (auth&&auth->enabled)?auth->secret:NULL;
}
